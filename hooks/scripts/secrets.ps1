#!/usr/bin/env pwsh
<#
.SYNOPSIS
  PreToolUse secrets guard: cteni, zapis i vypis souboru se secrets konci deny; seda zona audit (hook mlci).

.DESCRIPTION
  ASCII-ONLY zdroj (viz _common.ps1); lidske texty jsou v hooks/config/defaults.json.
  Verze v komentarich (A179-O19, A179-O23 N6): "0.3.1" = vydani 0.4.0 (vyvijelo se pod 0.3.1), "0.3.2" = 0.4.3 (do GSD TASK-195 tu stalo 0.4.1, do GSD TASK-207 0.4.2 - vydani 0.4.2 nese jen opravu kopie a presunu; vydani 0.4.1 nese jen git branch -d, AOPT-O29).
  Do 0.4.0 (ZOPT-Q102) tu v SYNOPSIS stalo "konci deny nebo ask".
  Fail-closed stejne jako gate.ps1: vyjimka, vadny vstup i neznamy nastroj = exit 2.

  Nelogujeme obsah nastroju ani promptu - do rozhodnuti jde jen cesta nebo prikaz,
  a ven jen duvod.
#>

$script:InternalMessage = 'secrets.ps1: internal error, blocked'
trap {
    $msg = $script:InternalMessage
    # Nalez Amber D1: README slibovalo diagnostiku i pro secrets.ps1, kod ji nemel.
    # Sjednoceno smerem ke kodu - stejne jako v gate.ps1 je opt-in a NEOSLABUJE
    # fail-closed: blokuje se dal, jen se navic rekne proc.
    if ($env:SINOGARD_HOOKS_DEBUG -eq '1') {
        $msg = $msg + " [debug] " + $_.Exception.Message + " @ " + $_.InvocationInfo.PositionMessage
    }
    try { Write-HookStderr $msg } catch { [Console]::Error.Write($msg) }
    exit 2
}

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot '_common.ps1')

$PluginRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$script:PluginRootPath = $PluginRoot

$script:ReadTools  = @('Read')
$script:WriteTools = @('Edit', 'Write', 'MultiEdit', 'NotebookEdit')
$script:CmdTools   = @('Bash', 'PowerShell')

# Write-GateAudit (od 0.2.0 v _common.ps1) cte rezim a nastroj ze scope skriptu - vychozi
# hodnoty MUSI stat driv, nez je nekdo precte (StrictMode; v tele auditu by vyjimku spolkl catch).
$script:PermissionMode = 'default'
$script:ToolName = ''

# ------------------------------------------------------------- pomocnici ---

function Test-AnyPattern([string]$Text, $Patterns) {
    foreach ($p in $Patterns) {
        if ([string]::IsNullOrWhiteSpace([string]$p)) { continue }
        if ([regex]::IsMatch($Text, [string]$p, 'IgnoreCase')) { return $true }
    }
    return $false
}

function Get-BaseName([string]$NormalPath) {
    $idx = $NormalPath.LastIndexOf('/')
    if ($idx -ge 0) { return $NormalPath.Substring($idx + 1) }
    return $NormalPath
}

# Je soubor verzovany gitem? Neznama odpoved je 'ne' - nikdy allow ze slabosti.
function Test-GitTracked([string]$RepoDir, [string]$RelativePath) {
    if ([string]::IsNullOrWhiteSpace($RepoDir)) { return $false }
    if (-not (Test-SafePath $RepoDir)) { return $false }
    try {
        $null = & git -C $RepoDir ls-files --error-unmatch -- $RelativePath 2>$null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

function Get-RelativeToCwd([string]$NormalPath, [string]$CwdNormal) {
    if ($NormalPath.StartsWith($CwdNormal + '/')) { return $NormalPath.Substring($CwdNormal.Length + 1) }
    return $NormalPath
}

# ------------------------------------------------------- glob nad cestou (bod 11) ---

# Glob -> regex nad normalizovanou cestou (`/`, lowercase). `*` a `?` neprekracuji `/`,
# `**` ano. Bez kotev - ty doplnuje volajici.
function ConvertTo-GlobRegex([string]$Glob) {
    # Zastupny znak pro `**` je [char]1 - `u{...}` Windows PowerShell 5.1 nezna.
    $mark = [string][char]1
    $r = [regex]::Escape($Glob)
    $r = $r.Replace('\*\*', $mark)
    $r = $r.Replace('\*', '[^/]*').Replace('\?', '[^/]')
    return $r.Replace($mark, '.*')
}

# Miri glob na chranenou CESTU? Dve cesty k `ask`:
#   (a) `denyPathPatterns` sedne DOSLOVA na text globu - `~/.ssh/*` nese `/.ssh/`;
#   (b) glob dokaze padnout na kanonickou chranenou cestu z `protectedPaths`: posledni
#       segmenty globu se zarovnaji na segmenty kanonicke cesty (`~/.aws/*` -> `.aws/credentials`),
#       u `**` se kanonicka cesta zkousi za libovolnym prefixem.
# Glob, ktery adresar chranene cesty NEJMENUJE (`cat *`, `*.json`), na cestu nemiri - to je
# trida chranena jmenem a resi ji volajici auditem (vyrok 7).
#
# !! C1 (delta review Amber 2026-09-13, vada vyroku 7): glob, ktery na secret MIRI VZOREM
# (`*.env`, `.env*`, `*secrets.json`), je jina trida nez glob, ktery na chranene jmeno NARAZI
# NAHODOU (`*.yml` ~ `secrets.yml`). Prvni tvar 0.2.0 slil obe do auditu a `cat *.env` zacal
# mlcet - regrese proti 0.1.11 (`ask`), pricemz `permissions.deny` v GSD kryje jen tool Read.
# Rozliseni je DOSLOVNE nad textem globu, zadne cteni disku:
#   (c) `envFile.denyNames` sedne na JMENO globu (`*.env` -> `\.env$`), stejne jako `.pem`
#       sedi na `denyPathPatterns`;
#   (d) glob bez zastupnych znaku se ROVNA chranenemu jmenu (`*.env` -> `.env`, `.env*` -> `.env`,
#       `*secrets.json` -> `secrets.json`) - glob to jmeno vypisuje, ne trefuje.
# Co tim zustava mez (README 9): `cat *` a `.en?` - glob bez pripony nebo se zastupnym znakem
# uvnitr jmena deterministicky nerozlisit; audit + pojmenovana mez se spoustecem.
function Test-GlobAimsAtProtectedPath([string]$GlobNorm, $Sec) {
    if (Test-AnyPattern $GlobNorm @(Get-Field $Sec 'denyPathPatterns' @())) { return $true }
    if (Test-AnyPattern $GlobNorm @(Get-Field $Sec 'auditPathPatterns' @())) { return $true }
    $globBase = Get-BaseName $GlobNorm
    if (Test-AnyPattern $globBase @(Get-Field (Get-Field $Sec 'envFile') 'denyNames' @())) { return $true }
    $literal = ($globBase -replace '[\*\?]', '')
    if ($literal -ne '') {
        foreach ($known in @(Get-Field $Sec 'protectedBaseNames' @())) {
            if ($literal -eq ([string]$known).ToLowerInvariant()) { return $true }
        }
    }
    $globRegex = '^' + (ConvertTo-GlobRegex $GlobNorm) + '$'
    $gsegs = @($GlobNorm.Split('/'))
    foreach ($p in @(Get-Field $Sec 'protectedPaths' @())) {
        $canonical = ([string]$p).ToLowerInvariant().Replace('\', '/')
        if ($canonical -eq '') { continue }
        $csegs = @($canonical.Split('/'))
        $sample = ''
        if ($GlobNorm.Contains('**')) {
            $starAt = -1
            for ($i = 0; $i -lt $gsegs.Count; $i++) { if ($gsegs[$i].Contains('**')) { $starAt = $i; break } }
            $prefix = if ($starAt -gt 0) { (@($gsegs[0..($starAt - 1)]) -join '/') + '/' } else { '' }
            $sample = $prefix + 'q/' + $canonical
        } else {
            if ($gsegs.Count -lt $csegs.Count) { continue }
            $head = @()
            if ($gsegs.Count -gt $csegs.Count) { $head = @($gsegs[0..($gsegs.Count - $csegs.Count - 1)]) }
            $sample = (@($head) + @($csegs)) -join '/'
        }
        if ([regex]::IsMatch($sample, $globRegex, 'IgnoreCase')) { return $true }
    }
    return $false
}

# --------------------------------------------------------- pravidlo cesty ---

# Absolutni normalizovana cesta: relativni se pripoji k cwd hooku, `.` a `..` se sbali ciste retezcove
# ([IO.Path]::GetFullPath nesaha na disk). Junction/symlink se NEresi (README omezeni 25).
# GSD TASK-207 (0.4.2): $BaseDir = adresar, vuci kteremu se relativni cesta dosazuje (vychozi cwd hooku); jen posouzeni
# zapisu v Test-SecretPath (3) ho dosazuje z mnoziny Get-CwdReading.
function Get-AbsoluteNormalPath([string]$Path, [string]$BaseDir = $null) {
    $n = ConvertTo-NormalPath $Path
    if ($n -eq '') { return '' }
    if ($n -notmatch '^([a-z]:/|/)') {
        $baseRaw = if ($null -ne $BaseDir -and $BaseDir -ne '') { $BaseDir } else { [string]$script:Cwd }
        $cwd = ConvertTo-NormalPath $baseRaw
        if ($cwd -ne '') { $n = $cwd.TrimEnd('/') + '/' + $n }
    }
    # R2 (/code-review kolo 2): `\` je oddelovac jen na Windows - jinde je to znak jmena a `..` by se nesbalilo.
    $sep = [System.IO.Path]::DirectorySeparatorChar
    try { $n = ([System.IO.Path]::GetFullPath($n.Replace([char]47, $sep))).Replace($sep, [char]47).ToLowerInvariant() } catch { }
    return $n
}

# Meni prikaz pracovni adresar pred zapisem? Pak relativni cil nejde dosadit k cwd hooku (R2, /code-review kolo 2:
# `Set-Location <kopie pluginu>; Set-Content hooks/hooks.json '{}'`).
function Test-CwdChange([string]$Command) {
    return [regex]::IsMatch([string]$Command, '(?i)(^|[\s;&|({])(cd|chdir|pushd|popd|set-location|sl|push-location|pop-location)(\s|;|$)')
}
$script:CwdUncertain = $false
# GSD TASK-207 (0.4.2, S042-N1, N4, N8, N9; Z117-Q23 = A): MNOZINA adresaru, ve kterych muze prikaz zapisovat relativni cestou
# (cwd hooku + cil kazdeho doslovneho `cd`). Prazdna = jen cwd hooku (nastroje nad souborem).
$script:CwdSet = @()
# Kazdy vyskyt slova, ktere meni adresar - siroce (i za uvozovkou, `cd..` a `cd\` funkce PowerShellu), aby cteni nic nevynechalo.
$script:CwdWordPattern = '(?i)(?<![\w.\-/\\:$@%])(cd|chdir|pushd|popd|set-location|sl|push-location|pop-location)(?![\w\-])'
# GSD TASK-207 (0.4.2, AOPT-O44, rozhodla Amber): doslovny `cd` se cte JEN v prikazu, ktery cely projde POVOLENYM VYCTEM
# (Test-CwdAllowlisted) - jinak plati stav 0.4.1 "nejiste". Do kola 2 /code-review tu stal vycet zakazanych konstrukci
# (skryvajici volani, zastrena slova, slova Bashe pred prikazem); kazde kolo v nem naslo dalsi tvar (CR-1 az CR-4,
# CR-9 az CR-11), proto povoleny vycet: tvar, ktery hook nezna, = nejiste = deny jako v 0.4.1, nikdy ticho.
#
# Povoleno: statementy oddelene `;`, `&&`, `||` a koncem radku; v kazdem statementu prvni slovo = prosty nazev prikazu
# (`^[A-Za-z][A-Za-z0-9._-]*$`, mimo $script:CwdAllowDenyHeads) a za nim argumenty. Argumenty smi nest uvozovky, glob a
# v Bashi `$JMENO` / `${JMENO}`, v PowerShellu `$jmeno` / `$env:JMENO`; presmerovani `>`, `>>`, `<`.
# Zakazano kdekoli v prikazu: `(`, `)`, `{`, `}`, roura `|`, samostatne `&`, zpetny apostrof, `@`, `[` / `]` a `::`
# v PowerShellu, `$(` v PowerShellu i v uvozovkach, `\` v Bashi i v uvozovkach, `#` mimo uvozovky a heredoc `<<` v Bashi,
# v Bashi `$` jinak nez pred jmenem promenne, neuzavrena uvozovka. Slovo zmeny adresare (`$script:CwdWordPattern`) jinde
# nez jako prvni slovo statementu = nejiste; statement `cd` za jinym statementem = nejiste (brana Grace S042-N14).
$script:CwdAllowDenyHeads = @(
    'if', 'then', 'else', 'elif', 'fi', 'do', 'done', 'while', 'until', 'for', 'case', 'esac', 'select', 'function', 'filter',
    'time', 'coproc', 'exec', 'eval', 'source', 'alias', 'unalias', 'builtin', 'command', 'env', 'sudo', 'doas', 'xargs',
    'nohup', 'nice', 'timeout', 'trap', 'declare', 'typeset', 'export', 'set', 'shopt', 'hash', 'enable', 'local', 'readonly',
    'bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'pwsh', 'pwsh.exe', 'powershell', 'powershell.exe', 'cmd', 'cmd.exe', 'wsl',
    'wsl.exe', 'start', 'call', 'iex', 'invoke-expression', 'invoke-command', 'icm', 'start-process', 'saps', 'start-job',
    'invoke-item', 'ii', 'set-alias', 'new-alias', 'sal', 'nal', 'import-module', 'ipmo', 'new-module', 'nmo',
    'new-psdrive', 'ndr', 'mount', 'subst', 'subst.exe', 'net', 'net.exe', 'push-location', 'pop-location', 'pushd', 'popd',
    'foreach-object', 'where-object', 'invoke-command', 'new-variable', 'set-variable', 'set-item', 'si',
    # Delta Grace S042-N23, AOPT-O53: v PowerShellu je poloha retezec cesty - `New-Item -ItemType Junction` za `Set-Location`
    # udela z cile odkaz na miste a dalsi relativni zapis jde za nim.
    'new-item', 'ni'
)
function Test-CwdAllowlisted([string]$Command, [bool]$IsBash) {
    $t = [string]$Command
    if ($t.Contains('`')) { return $false }
    # /code-review kolo 3 CR-13, CR-14: znak mimo ASCII (PowerShell bere typograficke uvozovky a pomlcky jako ' " -) a `^`
    # (escape cmd) - hook je necte jako shell, proto mimo vycet.
    if ($t -match '[^\x00-\x7F]' -or $t.Contains('^')) { return $false }
    if ($IsBash) {
        if ($t.Contains('<<')) { return $false }
        # /code-review kolo 3 CR-17: jeden pruchod regexem (drive Substring za kazdym `$` = kvadraticky cas nad dlouhym prikazem)
        if ([regex]::IsMatch($t, '\$(?![A-Za-z_]|\{[A-Za-z_][A-Za-z0-9_]*\})')) { return $false }
        # Brana Grace S042-N13 (B), AOPT-O52: `\` KDEKOLI (i v uvozovkach) - escapovana uvozovka uvnitr "..." rozhodi sledovani
        # uvozovek nize a kod Bashe by se cetl jako text v uvozovkach.
        if ($t.Contains('\')) { return $false }
    } else {
        if ($t.Contains('@') -or $t.Contains('::')) { return $false }
        # Brana Grace S042-N13 (P), AOPT-O52: podvyraz `$(` se v PowerShellu vykona i uvnitr dvojitych uvozovek.
        if ($t.Contains('$(')) { return $false }
    }
    $segments = New-Object System.Collections.ArrayList
    $buf = New-Object System.Text.StringBuilder
    $q = [char]0
    $n = $t.Length
    for ($i = 0; $i -lt $n; $i++) {
        $c = $t[$i]
        if ($q -ne [char]0) {
            if ($c -eq $q) { $q = [char]0 }
            [void]$buf.Append($c); continue
        }
        if ($c -eq '"' -or $c -eq "'") { $q = $c; [void]$buf.Append($c); continue }
        if ('(){}'.IndexOf($c) -ge 0) { return $false }
        if (-not $IsBash -and ($c -eq '[' -or $c -eq ']')) { return $false }
        if ($IsBash -and $c -eq '#') { return $false }
        if ($c -eq ';' -or $c -eq "`n" -or $c -eq "`r") { [void]$segments.Add($buf.ToString()); [void]$buf.Clear(); continue }
        if ($c -eq '&' -or $c -eq '|') {
            if (($i + 1) -lt $n -and $t[$i + 1] -eq $c) { [void]$segments.Add($buf.ToString()); [void]$buf.Clear(); $i++; continue }
            return $false
        }
        [void]$buf.Append($c)
    }
    if ($q -ne [char]0) { return $false }
    [void]$segments.Add($buf.ToString())
    $cwdHeads = 0
    $seenOther = $false
    foreach ($s in $segments) {
        $s = ([string]$s).Trim()
        if ($s -eq '') { continue }
        $head = ($s -split '\s+', 2)[0]
        if ($head -notmatch '^[A-Za-z][A-Za-z0-9._\-]*$') { return $false }
        if ($script:CwdAllowDenyHeads -contains $head.ToLowerInvariant()) { return $false }
        if ([regex]::IsMatch($head, ('^' + $script:CwdWordPattern.Substring(4) + '$'), 'IgnoreCase')) {
            # Brana Grace S042-N14, AOPT-O52: doslovny `cd` se cte jen, kdyz pred nim stoji jen statementy `cd` (kazdy cteny
            # v Get-CwdReading, jinak nejiste). Jiny statement pred `cd` muze cil na disku zalozit nebo nahradit (odkaz,
            # `subst`) driv, nez `cd` probehne - kontrola na disku (Test-CwdTargetPlain) vidi stav v dobe, kdy hook bezi.
            if ($seenOther) { return $false }
            $cwdHeads++
        } else {
            $seenOther = $true
        }
    }
    # kazde slovo zmeny adresare musi byt prvnim slovem statementu (ne v argumentu, ne v uvozovkach)
    if ([regex]::Matches($t, $script:CwdWordPattern).Count -ne $cwdHeads) { return $false }
    return $true
}

# Cil `cd` za pozici $Start (hned za slovem prikazu), nebo $null = necitelny. Citelny je jen JEDEN doslovny ABSOLUTNI cil bez
# expanze (promenna, glob, `~`, substituce, prepinac, `-`), za kterym konci statement. Na Windows je absolutni jen `X:/...`;
# v Bashi i tvar Git Bash `/x/...` (prevede se na `X:/...`), jiny `/...` necitelny (koren MSYS hook nezna). `\` v Bashi je escape -
# necitelny. Disk se necte: mnozina v Get-CwdReading drzi i adresar pred `cd`, takze selhany `cd` nic neskryje.
function Read-CwdTarget([string]$Text, [int]$Start, [bool]$IsBash) {
    $n = $Text.Length
    $i = $Start
    if ($i -ge $n -or ($Text[$i] -ne ' ' -and $Text[$i] -ne "`t")) { return $null }
    while ($i -lt $n -and ($Text[$i] -eq ' ' -or $Text[$i] -eq "`t")) { $i++ }
    if (-not $IsBash) {
        $pm = $script:CwdPathParamRegex.Match($Text, $i)
        if ($pm.Success) { $i += $pm.Length }
    }
    if ($i -ge $n) { return $null }
    $q = $Text[$i]
    if ($q -eq '"' -or $q -eq "'") {
        $close = $Text.IndexOf($q, $i + 1)
        if ($close -lt 0) { return $null }
        $tok = $Text.Substring($i + 1, $close - $i - 1)
        $j = $close + 1
        if ($tok -match '[\$`"'']') { return $null }
    } else {
        $j = $i
        while ($j -lt $n -and (" `t`n`r;&|)}").IndexOf($Text[$j]) -lt 0) { $j++ }
        $tok = $Text.Substring($i, $j - $i)
        if ($tok -match '[\$`"''*?\[\]{}()!%<>#]') { return $null }
    }
    if ($tok -eq '' -or $tok.StartsWith('-') -or $tok.StartsWith('~')) { return $null }
    if ($IsBash -and $tok.Contains('\')) { return $null }
    while ($j -lt $n -and ($Text[$j] -eq ' ' -or $Text[$j] -eq "`t")) { $j++ }
    if ($j -lt $n -and ("`n`r;&|)}").IndexOf($Text[$j]) -lt 0) { return $null }
    $p = $tok.Replace('\', '/')
    if ([System.IO.Path]::DirectorySeparatorChar -eq '\') {
        if ($IsBash -and $p -match '^/([A-Za-z])(/.*)?$') {
            $rest = if ($Matches[2]) { [string]$Matches[2] } else { '/' }
            $p = $Matches[1] + ':' + $rest
        }
        if ($p -notmatch '^[A-Za-z]:/') { return $null }
    } elseif (-not $p.StartsWith('/')) {
        return $null
    }
    # /code-review kolo 3 CR-13 - CR-15: citelny je jen cil z pismen, cislic, mezery a `. _ - / :` (bez `~` kratkeho jmena 8.3,
    # `^`, typografickych uvozovek; dvojtecka jen za pismenem disku, zadna cast s teckou / mezerou na konci - S042-N22), ktery
    # na disku nemiri jinam, nez jak je napsany (Test-CwdTargetPlain).
    if ($p -notmatch '^[A-Za-z0-9 ._/:\-]+$') { return $null }
    # Delta Grace S042-N22, AOPT-O53: Git Bash a Win32 ctou dva pravopisy jinak - dvojtecku mimo pozici disku (Git Bash ji
    # ulozi jako jiny znak, .NET ji cte jako proud nebo cestu relativni k disku) a casti s teckou / mezerou na konci (Win32 je
    # zahodi, Git Bash ne). Test-CwdTargetPlain by takovou cestu vzal za prostou -> nejiste (jako 0.4.1).
    $body = if ($p -match '^[A-Za-z]:') { $p.Substring(2) } else { $p }
    if ($body.Contains(':')) { return $null }
    foreach ($part in $body.Split('/')) {
        if ($part -eq '' -or $part -eq '.' -or $part -eq '..') { continue }
        if ($part.EndsWith('.') -or $part.EndsWith(' ')) { return $null }
    }
    $abs = Get-AbsoluteNormalPath $p
    if (-not (Test-CwdTargetPlain $abs)) { return $null }
    return $abs
}

# /code-review kolo 3 CR-15: cil `cd` jinym pravopisem tehoz adresare (kratke jmeno 8.3, junction / symlink, disk `subst`,
# sitovy disk) by relativni zapis posoudil mimo chraneny vzor - v 0.4.1 ho drzel stav "nejiste". Cil je citelny, jen kdyz
# kazda EXISTUJICI cast cesty ma na disku presne toto jmeno (vycet slozky rodice; jmeno 8.3 vrati dlouhe jmeno) a neni bodem
# reparse, a disk neni `subst` ani sitovy. Neexistujici cast konci kontrolu (`cd` do ni selze; mnozina drzi i cwd hooku) -
# plati jen proto, ze pred ctenym `cd` nestoji jiny statement, ktery by ji zalozil (Test-CwdAllowlisted, brana Grace S042-N14).
# Disk se cte v dobe, kdy hook bezi; proces spusteny drive (na pozadi) ho muze zmenit mezi kontrolou a `cd` (mez README 25).
$script:CwdPathParamRegex = [regex]::new('\G(?i)-(path|literalpath|lp)[ \t]+')
$script:CwdSubstDrives = $null
function Test-CwdTargetPlain([string]$Abs) {
    if ([System.IO.Path]::DirectorySeparatorChar -ne '\') { $segs = @($Abs.TrimStart('/').Split('/')); $cur = '/' }
    else {
        if ($Abs -notmatch '^([A-Za-z]):') { return $false }
        $drive = $Matches[1].ToUpperInvariant()
        try {
            $di = New-Object System.IO.DriveInfo ($drive + ':')
            if ($di.DriveType -eq [System.IO.DriveType]::Network) { return $false }
        } catch { return $false }
        if ($null -eq $script:CwdSubstDrives) {
            $script:CwdSubstDrives = @()
            $exe = [System.IO.Path]::Combine([string]$env:SystemRoot, 'System32', 'subst.exe')
            if (-not [string]::IsNullOrWhiteSpace([string]$env:SystemRoot) -and [System.IO.File]::Exists($exe)) {
                $script:CwdSubstDrives = @(& $exe 2>$null | ForEach-Object { if ([string]$_ -match '^([A-Za-z]):') { $Matches[1].ToUpperInvariant() } })
            }
        }
        if (@($script:CwdSubstDrives) -contains $drive) { return $false }
        $segs = @($Abs.Substring(2).TrimStart('/').Split('/'))
        $cur = $drive + ':\'
    }
    foreach ($s in $segs) {
        if ($s -eq '' -or $s -eq '.') { continue }
        if ($s -eq '..') { return $false }
        # .NET, ne Join-Path / Test-Path: ty na disku, ktery neexistuje, hodi chybu (CI runner bez `W:` - interni chyba hooku)
        $next = [System.IO.Path]::Combine($cur, $s)
        if (-not ([System.IO.Directory]::Exists($next) -or [System.IO.File]::Exists($next))) {
            # Brana Grace S042-N17, AOPT-O52: Exists vraci false i pri odepreni pristupu, neplatnem jmenu nebo prilis dlouhe
            # ceste. Prosty (chybejici) je cil jen, kdyz GetAttributes rekne "nenalezeno"; jina chyba = neni prosty.
            try { [void][System.IO.File]::GetAttributes($next) }
            catch [System.IO.FileNotFoundException] { return $true }
            catch [System.IO.DirectoryNotFoundException] { return $true }
            catch { return $false }
            return $false
        }
        try {
            $hits = @([System.IO.Directory]::GetFileSystemEntries($cur, $s) | ForEach-Object { [System.IO.Path]::GetFileName($_) })
            if (@($hits | Where-Object { $_ -ieq $s }).Count -eq 0) { return $false }
            if (([System.IO.File]::GetAttributes($next) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        } catch { return $false }
        $cur = $next
    }
    return $true
}

# Kde muze prikaz zapisovat relativni cestou (GSD TASK-207, 0.4.2). Bez slova `cd` (Test-CwdChange) = cwd hooku, jako drive.
# Se slovem `cd`: prikaz mimo povoleny vycet (Test-CwdAllowlisted, AOPT-O44) = NEJISTE jako do 0.4.1. V povolenem prikazu se
# cte KAZDY vyskyt slova ($script:CwdWordPattern): kdyz je kazdy `cd` / `chdir` / `Set-Location` / `sl` s citelnym cilem
# (Read-CwdTarget), je mnozina = cwd hooku + vsechny cile - SJEDNOCENI, nikdy nahrada: `cd` v podmince (`&&`, `||`) nebo
# selhany `cd` tak nic neskryje (S042-N4). Jiny `cd` (relativni cil, `cd -`, promenna, `cd..`) = NEJISTE. Nejiste cteni
# = jen cwd hooku, jako do 0.4.1 (mez README 25, /code-review kolo 1 CR-5, kandidat 0.4.3, AOPT-O43).
function Get-CwdReading([string]$Command) {
    $base = [string]$script:Cwd
    $unsure = @{ Uncertain = $true; Set = @($base) }
    if (-not (Test-CwdChange $Command)) { return @{ Uncertain = $false; Set = @($base) } }
    $isBash = ($script:ToolName -eq 'Bash')
    if (-not (Test-CwdAllowlisted $Command $isBash)) { return $unsure }
    $set = New-Object System.Collections.ArrayList
    [void]$set.Add($base)
    foreach ($m in [regex]::Matches($Command, $script:CwdWordPattern)) {
        $word = $m.Groups[1].Value.ToLowerInvariant()
        if (@('cd', 'chdir', 'set-location', 'sl') -notcontains $word) { return $unsure }
        $target = Read-CwdTarget $Command ($m.Index + $m.Length) $isBash
        if ($null -eq $target -or $target -eq '') { return $unsure }
        [void]$set.Add($target)
    }
    return @{ Uncertain = $false; Set = @($set) }
}

# A179-O20 / CR-AL1 (Amber 2026-10-23): shell rozvine i `[...]` a v Bashi `{a,b}`, nejen `*` a `?` - `cat .en[v]`,
# `cat ~/.aws/credential[s]`, `cat {.env,x}` do teto opravy prosly tichem (dira 0.3.0). Skupina se ROZVINE na doslovne
# kandidaty (mnozina znaku, rozsah `a-z`, alternativy, ciselna a znakova rada `{1..3}`) a kazdy kandidat jde pravidlem cesty;
# trefi-li nektery chraneny soubor, je cela cesta glob mirici na tajemstvi (`wildcardPath`, deny). Negace a tridy se
# rozviji nad abecedou jmen souboru (CR-AN3). Co rozvinout nejde (`/` ve skupine, neznama trida, rada s krokem, nulami
# doplnena rada) nebo by dalo vic nez $Limit kandidatu, = $null a volajici posoudi nadmnozinu (CR-AM5). Prevod skupin
# na regex globu (bez vyctu) = verze 0.4.3 (GSD TASK-190).
# Abeceda je mez: znak mimo ni (velke pismeno po normalizaci cesty neni, mezera, diakritika) negace nerozvine.
$script:GlobAlphabet = 'abcdefghijklmnopqrstuvwxyz0123456789._-'
$script:GlobClassChars = @{
    alpha = 'abcdefghijklmnopqrstuvwxyz'; lower = 'abcdefghijklmnopqrstuvwxyz'; upper = 'abcdefghijklmnopqrstuvwxyz'
    digit = '0123456789'; alnum = 'abcdefghijklmnopqrstuvwxyz0123456789'; xdigit = '0123456789abcdef'
    punct = '._-'; print = 'abcdefghijklmnopqrstuvwxyz0123456789._-'; graph = 'abcdefghijklmnopqrstuvwxyz0123456789._-'
    space = ''; blank = ''; cntrl = ''
}
function Expand-PathGlobGroups([string]$Path, [bool]$Braces, [int]$Limit = 64) {
    $acc = New-Object System.Collections.Generic.List[string]
    $acc.Add('')
    $i = 0
    while ($i -lt $Path.Length) {
        $ch = $Path[$i]
        $alts = $null
        $next = $i + 1
        if ($ch -eq '[') {
            # CR-AN3 (/code-review nad 824775e): negace `[!x]` / `[^x]` a trida `[[:alpha:]]` se rozviji nad abecedou jmen
            # souboru ($script:GlobAlphabet) - `cat deploy.pe[!x]` da kandidata `deploy.pem` (do teto opravy nadmnozina
            # `deploy.pe*` = ticho). Prazdna mnozina = Bash necha token doslova (zadny kandidat).
            # CR-AO2 (/code-review nad 54dc970): zastupne znaky PowerShellu negaci nemaji - `[!v]` je mnozina {!, v}.
            $j = $i + 1
            $neg = $false
            if ($Braces -and $j -lt $Path.Length -and ($Path[$j] -eq '!' -or $Path[$j] -eq '^')) { $neg = $true; $j++ }
            $set = New-Object System.Collections.Generic.List[string]
            $close = -1
            $k = $j
            while ($k -lt $Path.Length) {
                $c0 = $Path[$k]
                if ($c0 -eq ']' -and $k -gt $j) { $close = $k; break }
                if ($c0 -eq '/') { return $null }
                # CR-AO6: tridu ekvivalence `[[=v=]]` a symbol razeni `[[.v.]]` Bash zna, my ne = nadmnozina.
                if ($Braces -and $c0 -eq '[' -and $k + 1 -lt $Path.Length -and ($Path[$k + 1] -eq '=' -or $Path[$k + 1] -eq '.')) { return $null }
                if ($Braces -and $c0 -eq '[' -and $k + 1 -lt $Path.Length -and $Path[$k + 1] -eq ':') {
                    $ce = $Path.IndexOf(':]', $k + 2)
                    if ($ce -lt 0) { return $null }
                    $cls = $script:GlobClassChars[$Path.Substring($k + 2, $ce - $k - 2)]
                    if ($null -eq $cls) { return $null }
                    foreach ($x in $cls.ToCharArray()) { $s = [string]$x; if (-not $set.Contains($s)) { $set.Add($s) } }
                    $k = $ce + 2
                    continue
                }
                if ($k + 2 -lt $Path.Length -and $Path[$k + 1] -eq '-' -and $Path[$k + 2] -ne ']') {
                    $a = [int]$c0; $b = [int]$Path[$k + 2]
                    if ($b -lt $a -or ($b - $a) -gt $Limit) { return $null }
                    for ($c = $a; $c -le $b; $c++) { $s = ([string][char]$c).ToLowerInvariant(); if (-not $set.Contains($s)) { $set.Add($s) } }
                    $k += 3
                    continue
                }
                $s = ([string]$c0).ToLowerInvariant(); if (-not $set.Contains($s)) { $set.Add($s) }
                $k++
            }
            if ($close -gt 0) {
                if ($neg) {
                    $comp = New-Object System.Collections.Generic.List[string]
                    foreach ($x in $script:GlobAlphabet.ToCharArray()) { if (-not $set.Contains([string]$x)) { $comp.Add([string]$x) } }
                    $set = $comp
                }
                $alts = @($set)
                $next = $close + 1
            }
        } elseif ($Braces -and $ch -eq '{') {
            $depth = 0; $close = -1
            $commas = New-Object System.Collections.Generic.List[int]
            for ($k = $i; $k -lt $Path.Length; $k++) {
                if ($Path[$k] -eq '{') { $depth++ }
                elseif ($Path[$k] -eq '}') { $depth--; if ($depth -eq 0) { $close = $k; break } }
                elseif ($Path[$k] -eq ',' -and $depth -eq 1) { $commas.Add($k) }
            }
            if ($close -gt $i) {
                $body = $Path.Substring($i + 1, $close - $i - 1)
                $list = New-Object System.Collections.Generic.List[string]
                if ($commas.Count -gt 0) {
                    $start = $i + 1
                    $parts = New-Object System.Collections.Generic.List[string]
                    foreach ($cp in $commas) { $parts.Add($Path.Substring($start, $cp - $start)); $start = $cp + 1 }
                    $parts.Add($Path.Substring($start, $close - $start))
                    foreach ($p in $parts) {
                        $sub = Expand-PathGlobGroups $p $Braces $Limit
                        if ($null -eq $sub) { return $null }
                        foreach ($s in $sub) { $list.Add($s) }
                    }
                } elseif ($body -match '^(-?\d+)\.\.(-?\d+)$') {
                    # CR-AM3: nulami doplnena rada (`{01..03}`) dava jine kandidaty - nerozvijet (nadmnozina).
                    if ($Matches[1] -match '^-?0\d' -or $Matches[2] -match '^-?0\d') { return $null }
                    $a = [int]$Matches[1]; $b = [int]$Matches[2]
                    if ([Math]::Abs($b - $a) -gt $Limit) { return $null }
                    $step = if ($b -ge $a) { 1 } else { -1 }
                    for ($c = $a; $c -ne $b + $step; $c += $step) { $list.Add([string]$c) }
                } elseif ($body -match '^([a-z])\.\.([a-z])$') {
                    $a = [int][char]$Matches[1]; $b = [int][char]$Matches[2]
                    $step = if ($b -ge $a) { 1 } else { -1 }
                    for ($c = $a; $c -ne $b + $step; $c += $step) { $list.Add([string][char]$c) }
                } elseif ($body -match '^(-?\d+\.\.-?\d+|[a-z]\.\.[a-z])\.\.-?\d+$') {
                    # CR-AM3: rada s krokem (`{a..z..2}`) - Bash ji rozvine, my ne = nadmnozina (fail-closed).
                    # CR-AN8: jiny text s `..` (`{..}`, `{a..}`, `{1..x}`) rada neni - Bash ho necha doslova.
                    return $null
                }
                if ($list.Count -gt 0) { $alts = @($list); $next = $close + 1 }
            }
        }
        if ($null -eq $alts) { $alts = @([string]$ch) }
        $grown = New-Object System.Collections.Generic.List[string]
        foreach ($p in $acc) {
            foreach ($x in $alts) {
                $grown.Add($p + $x)
                if ($grown.Count -gt $Limit) { return $null }
            }
        }
        $acc = $grown
        $i = $next
    }
    return @($acc)
}

# CR-AM5: nadmnozina skupin - kazda `[...]` (a v Bashi `{...}`, i vnorena) = jeden `*` v ramci segmentu. `**` zadane
# uzivatelem zustava. CR-AN4 (/code-review nad 824775e): skupina vedle `*` uzivatele se s nim slije do JEDNE `*`
# (`deploy/[!_]*config` -> `deploy/*config`, ne `**`, ktera prekroci `/`). CR-AO8 (/code-review nad 54dc970): i dve
# skupiny kolem `*` (`deploy/[a-z]*[a-z]` -> `deploy/*`) - `**` uzivatele se odlozi znackou [char]3, beh `*` se slije.
# CR-AO6: trida ekvivalence `[[=v=]]` a symbol `[[.v.]]` jsou cast skupiny.
function ConvertTo-GroupSupersetGlob([string]$Path, [bool]$Braces) {
    $dbl = [string][char]3
    $s = $Path.Replace('**', $dbl)
    $s = [regex]::Replace($s, '\[[!^]?(\[[:=.][^\]]*[:=.]\]|[^\]/])*\]', '*')
    if ($Braces) {
        $prev = ''
        while ($prev -ne $s) { $prev = $s; $s = [regex]::Replace($s, '\{[^{}]*\}', '*') }
    }
    $s = [regex]::Replace($s, '\*+', '*')
    return $s.Replace($dbl, '**')
}

function Test-SecretPath([string]$Path, [bool]$IsWrite, $Config, [bool]$AllowGlob = $true, [bool]$ExpandGroups = $true) {
    $sec = Get-Field $Config 'secrets'
    $shapes = Get-Field $sec 'shapes'
    $norm = ConvertTo-NormalPath $Path
    if ($norm -eq '') { return $null }
    $base = Get-BaseName $norm

    # A179-O20 / CR-AL1: skupina `[...]` (a v Bashi `{...}`) v neuvozenem tokenu PRIKAZU = glob; viz Expand-PathGlobGroups.
    # CR-AM1: jen pro prikaz (Bash / PowerShell) - nastroje nad souborem (Read/Edit/Write) nesou doslovnou cestu
    # (`src/app/[locale]/[slug]/page.tsx`). Kandidat na chraneny soubor (deny) = `wildcardPath`; kandidat sede zony
    # (netrackovany `.env.dev`, cteni settings.local.json) = jeho vlastni verdikt jako u doslovne cesty (CR-AM4). Kdyz
    # nic nesedi, posoudi se i doslovny text - Bash nesedici glob necha doslova (CR-AM1).
    # CR-AM5: co rozvinout nejde, se posoudi jako NADMNOZINA (kazda skupina = `*`): miri-li na chranenou cestu NEBO sedne-li
    # na chranene jmeno, deny (fail-closed i tam, kde `*` sam dava jen audit `wildcardName`); jinak ticho.
    if ($AllowGlob -and $ExpandGroups -and ($script:ToolName -eq 'Bash' -or $script:ToolName -eq 'PowerShell') -and
        ($norm.Contains('[') -or ($script:ToolName -eq 'Bash' -and $norm.Contains('{')))) {
        $wp = (New-PolicyVerdict $sec 'wildcardPath' (([string](Get-Field $shapes 'wildcardPath' '{path}')).Replace('{path}', [string]$Path)))
        $braces = ($script:ToolName -eq 'Bash')
        $cands = Expand-PathGlobGroups $norm $braces
        if ($null -eq $cands) {
            $sup = ConvertTo-GroupSupersetGlob $norm $braces
            if (Test-GlobAimsAtProtectedPath $sup $sec) { return $wp }
            $supRegex = '^' + (ConvertTo-GlobRegex (Get-BaseName $sup)) + '$'
            foreach ($known in @(Get-Field $sec 'protectedBaseNames' @())) {
                if ([regex]::IsMatch([string]$known, $supRegex, 'IgnoreCase')) { return $wp }
            }
        } else {
            $grey = $null
            $envGrey = $false
            $envDeny = @(Get-Field (Get-Field $sec 'envFile') 'denyNames' @())
            foreach ($cand in $cands) {
                # CR-AN6: po prvnim netrackovanem `.env.<x>` (verdikt `envFileUntracked`) dalsi `.env.<x>` bez `denyNames`
                # nic noveho nerekne - bez `git ls-files` na kazdeho (`.env.{a..z}{0..1}` = 52 procesu git). CR-AO7: jen po
                # verdiktu `envFileUntracked`, ne po jine sede zone (`settingsLocal`) - prepis muze `envFileUntracked` zprisnit.
                $cb = Get-BaseName $cand
                if ($envGrey -and $cb -match '^\.env($|\.)' -and -not (Test-AnyPattern $cb $envDeny)) { continue }
                $v = Test-SecretPath $cand $IsWrite $Config $true $false
                if ($null -eq $v) { continue }
                if ($v.Decision -eq 'deny') {
                    if ($IsWrite) { return $v }
                    return $wp
                }
                if ($v.Id -eq 'envFileUntracked') { $envGrey = $true }
                if ($null -eq $grey) { $grey = $v }
            }
            if ($null -ne $grey) { return $grey }
        }
        # CR-AN7: `{...}` Bash rozvine vzdy (i bez souboru) - doslovny text bez `[` neexistuje a posuzovat se nema
        # (`cat .env.{example,sample}` = falesny audit `envFileUntracked`). Nesedici `[...]` Bash necha doslova (CR-AM1).
        if (-not $norm.Contains('[')) { return $null }
    }

    # Nalez Metis 21: `Get-Content .en?` shell rozvine na `.env`, ale kontrola vidi
    # `.en?`. Zastupny znak je neznamy cil -> Z3: ask. POZOR: ale NE u kazdeho globu:
    # `ls *.md` nebo `grep x *.ts` by se ptalo pokazde a takova brana se do tydne
    # vypne. Ptame se jen tehdy, kdyz ten glob DOKAZE padnout na chranene jmeno.
    # Nalez N26 (Tom, ziva ukazka): glob se vyhodnocoval i nad textem, ktery zadna
    # cesta neni. `git commit -m "**2**"` (hvezdicky z markdownu) dalo glob `**2**`,
    # ten sedne na `server.p12` a hook se ZEPTAL na commit message. Vyhodnocuje se
    # proto jen tam, kde glob DOOPRAVDY rozvine shell: nad NEUVOZENYM tokenem
    # v pozici cesty u prikazu, ktery soubory cte nebo kopiruje. Detail u
    # Get-PathCandidate; sem prichazi uz jen vysledek.
    #
    # TASK-106 bod 11 (0.2.0; N16 = navrh Hestie prijaty vyrokem 8 Amber 2026-09-12 v mandatu
    # Toma, N26 = vyrok 7): glob se posuzuje podle CELE normalizovane cesty, ne jen podle
    # jmena. Do 0.1.11 se `*.yml` srovnavalo se `secrets.yml` bez ohledu na adresar, takze
    # `head .github/workflows/*.yml` a `ls docs/technical/*.json` koncily dotazem (2 ze 3
    # dotazu `wildcardPath` ve vzorku faze 1; treti byl `echo **2` z doby pred N26).
    #   - trida chranena CESTOU (`denyPathPatterns` doslova nad textem globu, nebo glob, ktery
    #     MIRI na kanonickou chranenou cestu z `protectedPaths`) -> politika `wildcardPath` (od A179-O18 deny, viz
    #     nize; do review Amber B3 tu stalo "-> `ask` jako dosud" = stav do 0.3.0);
    #   - trida chranena JMENEM (`protectedBaseNames` sedne na posledni segment) -> AUDIT:
    #     hook mlci a zapise radek `secrets:wildcardName` (ne ticho bez stopy - bez zaznamu
    #     by se nikdy nezjistilo, jak casto k tomu doslo; ctenar auditu je od 0.2.0 kanarek
    #     a tests/_audit-report.ps1).
    # Semantika (N16): `*` a `?` neprekracuji `/`, `**` ano, kotvi se na hranici adresare -
    # tvar gitignore/pathspec, tedy tyz, jaky uz maji `denyPathPatterns`. Mez a spoustec
    # prehodnoceni (fixture adresar u invariantu) nese README.
    if ($AllowGlob -and $norm -match '[\*\?]') {
        # A179-O18 (Amber 2026-10-23): trida chranena CESTOU = politika `secrets.decisions.wildcardPath`, vychozi deny
        # (do 0.3.0 ask; vyvojova 0.3.1 audit) - obsah tajemstvi by vstoupil do kontextu modelu.
        if (Test-GlobAimsAtProtectedPath $norm $sec) {
            return (New-PolicyVerdict $sec 'wildcardPath' (([string](Get-Field $shapes 'wildcardPath' '{path}')).Replace('{path}', [string]$Path)))
        }
        $globRegex = '^' + (ConvertTo-GlobRegex $base) + '$'
        foreach ($known in @(Get-Field $sec 'protectedBaseNames' @())) {
            if ([regex]::IsMatch([string]$known, $globRegex, 'IgnoreCase')) {
                Write-GateAudit $script:ToolName 'secrets:wildcardName' 'allow' $Config
                return $null
            }
        }
        return $null
    }

    # (1) soubory prostredi maji vlastni politiku - verzovany .env.<x> je legitimni
    $envCfg = Get-Field $sec 'envFile'
    # `^\.env($|\.)`, ne `^\.env` - jinak by sem spadl i `.envrc`, ktery ma vlastni
    # tvrde pravidlo, a skoncil by v mekci vetvi "trackovany? -> allow".
    if ($base -match '^\.env($|\.)') {
        if (Test-AnyPattern $base @(Get-Field $envCfg 'allowNames' @())) { return $null }
        if (Test-AnyPattern $base @(Get-Field $envCfg 'denyNames' @())) {
            return @{ Id = 'secretFile'; Decision = 'deny'
                      Shape = (([string](Get-Field $shapes 'secretFile' '{path}')).Replace('{path}', [string]($Path))) }
        }
        $rel = Get-RelativeToCwd $norm (ConvertTo-NormalPath $script:Cwd)
        if (Test-GitTracked $script:Cwd $rel) { return $null }
        return (New-PolicyVerdict $sec 'envFileUntracked' (([string](Get-Field $shapes 'envFileUntracked' '{path}')).Replace('{path}', [string]($Path))))
    }

    # (2) tvrde zakazane tvary
    if (Test-AnyPattern $norm @(Get-Field $sec 'denyPathPatterns' @())) {
        return @{ Id = 'secretFile'; Decision = 'deny'
                  Shape = (([string](Get-Field $shapes 'secretFile' '{path}')).Replace('{path}', [string]($Path))) }
    }

    # (3) sebeochrana - soubory, kterymi se brana vypina (jen zapis)
    # Z117-Q23 = A (Tom 2026-10-08): konfigurace pluginu je chranena jen v NAINSTALOVANE kopii (`.claude/plugins/`),
    # ne ve vyvojovem klonu. Aby to neslo obejit relativni cestou z adresare kopie nebo `..`, posuzuje se navic
    # ABSOLUTNI cesta (relativni vuci cwd, `..` sbalene) - vzory se zkousi nad obema tvary.
    # R2 (/code-review kolo 2): navic (a) cokoli pod korenem PRAVE BEZICIHO pluginu (`$PluginRoot` - pokryje i
    # `--plugin-dir` a jiny CLAUDE_CONFIG_DIR) a (b) relativni cil v prikazu, ktery meni adresar - tam se cwd hooku
    # nevi, takze plati vzor 0.2.0 (`hooks/hooks.json`, `hooks/config/*` kdekoli).
    # GSD TASK-207 (0.4.2, S042-N1): absolutni tvar se dosazuje ke KAZDEMU adresari z mnoziny Get-CwdReading (cwd hooku + cile
    # doslovnych `cd`) - chraneny je zapis, kdyz sedne aspon v jednom. Mnozinu bere jeste Test-RootOrHomeDir (sonda
    # `.claude/...` pod korenem / domovem); vetev `.env` (Test-GitTracked) bere dal cwd hooku.
    $rootNorm = (ConvertTo-NormalPath $script:PluginRootPath).TrimEnd('/')
    $selfPatterns = @(Get-Field $sec 'selfProtectPathPatterns' @())
    $bases = @($script:CwdSet)
    if ($bases.Count -eq 0) { $bases = @([string]$script:Cwd) }
    $underRoot = $false
    $absHit = $false
    if ($IsWrite) {
        foreach ($b in $bases) {
            $abs = Get-AbsoluteNormalPath $Path ([string]$b)
            if ($rootNorm -ne '' -and $abs.StartsWith($rootNorm + '/hooks/')) { $underRoot = $true }
            if (Test-AnyPattern $abs $selfPatterns) { $absHit = $true }
        }
    }
    $relUncertain = ($script:CwdUncertain -and $norm -notmatch '^([a-z]:/|/)' -and
                     $norm -match '(^|/)hooks/(hooks\.json|config/[^/]+)$')
    if ($IsWrite -and ($underRoot -or $relUncertain -or (Test-AnyPattern $norm $selfPatterns) -or $absHit)) {
        # A179-O3 (Q16): agent nesmi umet vypnout vlastni pojistku - politika `selfProtect` je `deny` a prepis ji uvolnit nesmi.
        return (New-PolicyVerdict $sec 'selfProtect' (([string](Get-Field $shapes 'selfProtect' '{path}')).Replace('{path}', [string]($Path))))
    }

    # (4) seda zona - od 0.3.1 (ZOPT-Q102) jen cteni; zapis chyta sebeochrana vyse
    if (Test-AnyPattern $norm @(Get-Field $sec 'auditPathPatterns' @())) {
        return (New-PolicyVerdict $sec 'settingsLocal' (([string](Get-Field $shapes 'settingsLocal' '{path}')).Replace('{path}', [string]($Path))))
    }

    return $null
}

# ------------------------------------------------------- pravidlo prikazu ---

# Vytahne z prikazu tokeny v POZICI CESTY (TASK-106 bod 12, 0.2.0). Do 0.1.11 byl kandidatem
# kazdy token s teckou nebo lomitkem a kazdy retezec v uvozovkach - takze `$_.Key`,
# `SelectOption.Key` (identifikatory, N-H1: 3 ze 7 deny ve vzorku faze 1 vcetne mericiho
# prikazu) i proza v tele heredocu (`cat >> notes.md <<EOF` se jmeny `id_rsa`, `secrets.json`)
# koncily `deny secretFile`. Pozice cesty je:
#   (P1) cil presmerovani `<`, `>`, `>>` (cil `>`-tvaru je ZAPIS - i `2> soubor`; `2>&1` je
#        duplikace deskriptoru, ne soubor),
#   (P2) hodnota prepinace `--opt=hodnota`,
#   (P3) pozicni argument prikazu z `secrets.pathCommands` (cte/kopiruje soubory) - siroky
#        test (lomitko, tecka, `~`, `%`, `id_`, glob) a JEN TADY se vyhodnocuje glob (N26),
#   (P4) pozicni argument prikazu ze `secrets.writeCommands` (`tee`, `Set-Content`, ...) = ZAPIS,
#   (P5) pozicni argument JINEHO prikazu jen tehdy, kdyz token VYPADA jako cesta: lomitko, `~`,
#        `%`, tecka NA ZACATKU, prefix `id_` nebo presne chranene jmeno (`server.key`); bez mezer,
#   (a)  retezec v uvozovkach (literal ve vyrazu, Metis 23/24) tymz testem jako P5.
# N14 je podminka, ne bonus: `< ~/.ssh/id_rsa` (P1), `--file=~/.ssh/id_rsa` (P2), cesta v roure
# nebo pres xargs (P5 - lomitko) i heredoc pro shell/interpret zustavaji deny.
# Zapis (bod 9 + N-H3) je od 0.2.0 vlastnost KANDIDATA, ne prikazu: do 0.1.11 jeden priznak
# `$isWrite` nad celym textem udelal z `cat ~/.claude/settings.json 2>/dev/null` "zapis do
# souboru, kterym se brana vypina" (2x ve vzorku faze 1).
$script:PathReadCommandsFallback = @(
    'cat', 'type', 'get-content', 'gc', 'more', 'less', 'head', 'tail',
    'cp', 'copy', 'copy-item', 'mv', 'move', 'move-item',
    'ls', 'dir', 'get-childitem', 'gci', 'get-item', 'gi',
    'compress-archive', 'tar', 'zip', 'scp', 'rsync', 'findstr', 'select-string',
    'openssl', 'ssh-keygen', 'keytool', 'certutil', 'gpg'
)
$script:WriteCommandsFallback = @('tee', 'set-content', 'sc', 'out-file', 'add-content', 'ac')

# Siroky test cesty - pro prikazy, ktere soubory ctou (P3), cile presmerovani (P1) a hodnoty
# prepinacu (P2): tam je kazdy token s teckou nebo lomitkem pravdepodobne soubor.
function Test-PathLikeBroad([string]$Token) {
    return ($Token.Contains('/') -or $Token.Contains('\') -or
            $Token.StartsWith('.') -or $Token.StartsWith('~') -or $Token.StartsWith('%') -or
            $Token.Contains('.') -or $Token -match '^id_' -or
            $Token.Contains('*') -or $Token.Contains('?'))
}

# Uzky test cesty - pro pozicni argumenty OSTATNICH prikazu a pro literaly v uvozovkach (P5, a).
# `entityType.Key` ani `console.log(obj.key)` cestou nejsou; `.env`, `~/.aws/x`, `id_rsa`
# a presne chranene jmeno (`server.key` u `openssl -in`) ano. Token s mezerou je proza.
function Test-PathLikeStrict([string]$Token, $ProtectedNamesLower) {
    if ($Token -eq '' -or $Token -match '\s') { return $false }
    if ($Token.Contains('/') -or $Token.Contains('\')) { return $true }
    if ($Token.StartsWith('.') -or $Token.StartsWith('~') -or $Token.StartsWith('%')) { return $true }
    if ($Token -match '^id_') { return $true }
    if ($ProtectedNamesLower -contains $Token.ToLowerInvariant()) { return $true }
    return $false
}

# Telo heredocu, jehoz host je DATOVY prikaz (`cat >> x <<EOF`, `git commit -F - <<EOF`, `tee`),
# jsou data, ne cesty - proza v hlaseni nebo commit message se do rozboru nebere (bod 12, N-H6
# druhy nositel). Telo pro shell, interpret nebo NEZNAMY host je kod a rozebira se dal
# (`bash <<EOF / cat .env`, `python - <<PY / open('.env')`). Uvozujici radek se rozebira vzdy.
# Host je prvni token statementu, ve kterem `<<` stoji, po preskoceni obalu (`sudo`, `env`, ...);
# neznamy host = kod, tedy smerem k prisnosti.
function Remove-DataHeredocBody([string]$Command, $Config) {
    if ([string]::IsNullOrWhiteSpace($Command) -or $Command -notmatch '<<') { return $Command }
    $sec = Get-Field $Config 'secrets'
    $dataHosts = @(Get-Field $sec 'dataHeredocHosts' @('cat', 'tee', 'git'))
    $wrappers = @('sudo', 'doas', 'env', 'nice', 'nohup', 'time', 'timeout', 'command', 'builtin', 'exec', 'stdbuf')

    $joined = [regex]::Replace($Command, [regex]::Escape((Get-ScannerEscape)) + '\r?\n', ' ')
    $lines = [regex]::Split($joined, '\r?\n')
    $keep = New-Object System.Collections.ArrayList
    $i = 0
    while ($i -lt $lines.Count) {
        $line = $lines[$i]
        if (-not (Test-HeredocOutsideQuotes $line)) { [void]$keep.Add($line); $i++; continue }
        $ms = [regex]::Matches($line, $script:HeredocPattern)
        if ($ms.Count -eq 0) { [void]$keep.Add($line); $i++; continue }
        [void]$keep.Add($line)

        $delims = New-Object System.Collections.ArrayList
        foreach ($mm in $ms) {
            foreach ($g in 1, 2, 3) { if ($mm.Groups[$g].Success) { [void]$delims.Add($mm.Groups[$g].Value) } }
        }
        $outer = [regex]::Replace($line, $script:HeredocPattern, ' ')
        $stages = @(Split-Statement $outer)
        $j = $i + 1
        for ($d = 0; $d -lt $delims.Count; $d++) {
            $delim = [string]$delims[$d]
            $body = New-Object System.Collections.ArrayList
            while ($j -lt $lines.Count -and $lines[$j].Trim() -ne $delim) { [void]$body.Add($lines[$j]); $j++ }
            $stage = if ($d -lt $stages.Count) { [string]$stages[$d] } else { $outer }
            $hostExe = ''
            foreach ($tok in (Split-Arguments $stage)) {
                if ($tok.StartsWith('-')) { continue }
                $name = Get-ExecutableName $tok
                if ($wrappers -contains $name) { continue }
                $hostExe = $name; break
            }
            if ($dataHosts -notcontains $hostExe) { foreach ($b in $body) { [void]$keep.Add($b) } }
            $j++   # radek s ukoncovacim delimiterem
        }
        $i = $j
    }
    return ($keep -join "`n")
}

# N-C (TASK-117): zavorka seskupeni na okraji tokenu (`(Get-ChildItem`, `<soubor>)`) do cesty
# nepatri. Vedouci `(` se strhne vzdy, koncova `)` jen tehdy, kdyz je v tokenu NAVIC - `foo(1)`
# zustava cele.
function Remove-GroupingParen([string]$Token) {
    $x = [string]$Token
    if ($x.StartsWith('(')) { $x = $x.TrimStart('(') }
    while ($x.EndsWith(')')) {
        $open = @($x.ToCharArray() | Where-Object { $_ -eq '(' }).Count
        $close = @($x.ToCharArray() | Where-Object { $_ -eq ')' }).Count
        if ($close -le $open) { break }
        $x = $x.Substring(0, $x.Length - 1)
    }
    return $x
}

# N-C (TASK-117): obsah zavorkoveho seskupeni `( ... )` a `@( ... )` je SPUSTENY prikaz (PowerShell
# vyhodnoti seskupeni pred volanim, Bash `( ... )` je subshell). `$( ... )`, `<( ... )` a `>( ... )`
# uz rozebira Split-CommandLine. Volani metody nebo funkce (`.Replace(...)`, `foo(...)`,
# `[IO.File]::ReadAllText(...)`) seskupenim neni - zavorka hned za slovem, `]` nebo `)` se
# preskoci (jeho literal v uvozovkach chyta Get-PathCandidate bod (a)). Kvotove korektne.
function Get-GroupingSubcommand([string]$Text, [int]$Depth) {
    $out = New-Object System.Collections.ArrayList
    if ([string]::IsNullOrEmpty($Text) -or $Depth -gt 5) { return ,@($out) }
    $esc = Get-ScannerEscape
    $inSingle = $false
    $inDouble = $false
    $i = 0
    $n = $Text.Length
    while ($i -lt $n) {
        $c = $Text[$i]
        if ($inSingle) { if ($c -eq "'") { $inSingle = $false }; $i++; continue }
        if ($c -eq $esc -and ($i + 1) -lt $n) { $i += 2; continue }
        if ($c -eq '"') { $inDouble = -not $inDouble; $i++; continue }
        if ($c -eq "'" -and -not $inDouble) { $inSingle = $true; $i++; continue }
        if ($c -eq '(') {
            $prev = if ($i -gt 0) { $Text[$i - 1] } else { ' ' }
            $isGroup = -not ([char]::IsLetterOrDigit($prev) -or $prev -eq '_' -or $prev -eq ']' -or
                             $prev -eq ')' -or $prev -eq '.' -or $prev -eq '$' -or $prev -eq '<' -or $prev -eq '>')
            $j = Find-CloseParen $Text ($i + 1)
            if ($isGroup) {
                $len = [Math]::Max(0, ($j - 1) - ($i + 1))
                if ($len -gt 0) {
                    $body = $Text.Substring($i + 1, $len)
                    foreach ($s in (Split-CommandLine $body)) { [void]$out.Add($s) }
                    foreach ($s in (Get-GroupingSubcommand $body ($Depth + 1))) { [void]$out.Add($s) }
                }
                $i = $j; continue
            }
        }
        $i++
    }
    return ,@($out)
}

# Z117-Q25 = A (Tom 2026-10-08 21:24): kam kopie / presun ZAPISE. Cil = hodnota `-Destination` (i `-Destination:x`
# a zkratky `-Des...`, ktere PowerShell prijme), cil `-t` / `--target-directory` (GNU), jinak POSLEDNI pozicni argument.
# Adresarovy cil se slozi s jmenem kazdeho zdroje (`cp settings.json .claude/` zapise `.claude/settings.json`) - bez
# cteni disku se proto skladani dela VZDY, i kdyz cil soubor je (`b` i `b/a` jsou kandidati zapisu; neskodne).
# `xcopy` = tytez pravidla (prepinace `/x`); `robocopy <zdroj> <cil> [soubory]` = cil + cil/<soubor> pro kazdy soubor.
# Mimo: glob v cili (`robocopy x .claude *.json`) - kandidat nese `*` a vzory chranenych cest na nem nesednou.
# Z117-Q26 = A (A117-N5): podprikazy z tel slozenych zavorek (kvotove korektne - Get-ScriptBlockBodies; `@{ }`,
# `${x}`, `stash@{0}` blok neotviraji), rekurzivne vcetne seskupeni uvnitr tela.
function Get-BraceSubcommand([string]$Text, [int]$Depth) {
    $out = New-Object System.Collections.ArrayList
    if ([string]::IsNullOrWhiteSpace($Text) -or $Depth -gt 5 -or -not $Text.Contains('{')) { return ,@($out) }
    foreach ($blk in (Get-ScriptBlockBodies $Text).Blocks) {
        $body = [string]$blk.Body
        foreach ($s in (Split-CommandLine $body)) {
            [void]$out.Add($s)
            foreach ($s2 in (Get-BraceSubcommand ([string]$s) ($Depth + 1))) { [void]$out.Add($s2) }
        }
        foreach ($s in (Get-GroupingSubcommand $body ($Depth + 1))) { [void]$out.Add($s) }
    }
    return ,@($out)
}

$script:CopyMoveExe = @('cp', 'copy', 'copy-item', 'cpi', 'mv', 'move', 'move-item', 'mi', 'xcopy', 'install', 'ln', 'rsync')
$script:RenameExe = @('rename-item', 'ren', 'rni')
$script:MoveExe = @('mv', 'move', 'move-item', 'mi')
# A117-N15 (Z117-Q25, delta review Amber 2026-10-09): kdyz jmeno zdroje NEJDE urcit (glob, cely adresar, rekurze
# `-r`/`-R`/`-a`/`--recursive`/`-Recurse`/`/E`/`/S`/`/MIR`, zdroj `x/.` nebo `x/*`), kopie do adresare, ktery chraneny
# soubor obsahuje (`.claude/`, kopie pluginu, `hooks/`, `hooks/config/`), ho muze prepsat - `cp cfg/* .claude/` mlcelo.
# Za cil se proto dosadi i kazde chranene jmeno, ktere v takovem adresari muze byt; rozhodne Test-SecretPath (ask jen
# tam, kde vzor chranene cesty opravdu sedne - `cp -r src dist` zustava ticho).
$script:ProtectedChildProbe = @('settings.json', 'settings.local.json', 'sinogard-hooks.json', 'hooks.json', 'defaults.json',
                                'config/defaults.json', 'hooks/hooks.json', 'hooks/config/defaults.json')
# A117-N27: seznam jmen je pevny vedle konfigurovatelnych `selfProtectPathPatterns` - jmeno pridane prepisem projektu
# chrani prima kontrola, sonda kopie s neznamym jmenem zdroje ne (README omezeni 25).
# A117-N24 (delta review Amber 04): rekurzivni kopie s neznamymi jmeny do PREDKA chraneneho adresare (`cp -r X/. .`,
# `cp -r X/. ~`, `robocopy X . /E`) prepise `./.claude/settings.json`, kdyz ho `X` obsahuje (sablona, jiny projekt).
# Sonda `.claude/...` pod KAZDYM cilem by ptala i u `cp -r src dist`, proto jen koren projektu (`.`, cwd,
# `$CLAUDE_PROJECT_DIR`) a domov (`~`, `$HOME`, `$env:USERPROFILE`, `%USERPROFILE%`); jiny predek = mez README 25.
$script:AncestorProbe = @('.claude/settings.json', '.claude/settings.local.json', '.claude/sinogard-hooks.json',
                          '.claude/plugins/_/hooks/hooks.json', '.claude/plugins/_/hooks/config/defaults.json')
function Test-RootOrHomeDir([string]$Dir) {
    $d = ((([string]$Dir) -replace '\\', '/').Trim('"', "'")).TrimEnd('/')
    if ($d -eq '' -or $d -match '^\.(/\.)*$') { return $true }
    # /code-review kolo 3 CR-16: `"$HOME/."`, `"${HOME}/./"` - casti `.` za promennou se zahodi (tvar je pak `$HOME`); `..` za
    # promennou korene / domova = jako koren (sonda `.claude/...`; 0.4.1 tu zamitala smycka "adresar neznamy").
    if ($d -match '^[\$%~]' -and $d.Contains('/')) {
        $vs = @($d.Split('/'))
        $vh = Test-RootOrHomeDir ([string]$vs[0])
        $rest = @($vs | Select-Object -Skip 1 | Where-Object { $_ -ne '' -and $_ -ne '.' })
        if ($vh -and @($rest | Where-Object { $_ -eq '..' }).Count -gt 0) { return $true }
        if ($vh -and $rest.Count -eq 0) { return $true }
    }
    if ($d -match '^(?i)(~|\$home|\$\{home\}|\$env:(userprofile|home|claude_project_dir)|%userprofile%|\$\{?claude_project_dir\}?)$') { return $true }
    # /code-review kolo 1 CR-2: aktualni adresar a domov dalsimi tvary s `$` / `%` (`$PWD`, `$(pwd)`, Bash `$USERPROFILE`, `%CD%`) -
    # do 0.4.1 je zamitala smycka "adresar neznamy" (odhad pod `$`-adresarem -> `.claude/...`), od 0.4.2 je musi poznat tady.
    # Tvar bez `$` / `%` (`(Get-Location)`) 0.4.1 propoustela - mez README 25, kandidat 0.4.3 (AOPT-O43).
    if ($d -match '^(?i)(\$\{?pwd\}?|\$env:pwd|\$\((pwd|get-location|gl)\)|\$\{?userprofile\}?|%cd%|%homepath%|\$\{?oldpwd\}?)$') { return $true }
    if ($d.Contains('$') -or $d.Contains('%')) { return $false }
    # GSD TASK-207 (0.4.2): relativni cil se dosazuje ke kazdemu adresari z mnoziny Get-CwdReading - `cd C:/Users; cp -r
    # X/. tomas` miri do domova. Do 0.4.1 to drzel vzor "relativni cil za `cd`" (sonda `tomas/hooks/hooks.json`).
    $bases = @($script:CwdSet)
    if ($bases.Count -eq 0) { $bases = @([string]$script:Cwd) }
    foreach ($b in $bases) {
        $abs = (Get-AbsoluteNormalPath $d ([string]$b)).TrimEnd('/')
        if ($abs -eq '') { continue }
        foreach ($r in @($script:Cwd, $env:CLAUDE_PROJECT_DIR, $env:USERPROFILE, $env:HOME)) {
            if ([string]::IsNullOrWhiteSpace([string]$r)) { continue }
            if ((Get-AbsoluteNormalPath ([string]$r)).TrimEnd('/') -eq $abs) { return $true }
        }
    }
    return $false
}
# $Deep: kopie prenasi i podadresare (rekurze, `mv`) - jen tehdy muze vzniknout `<cil>/.claude/...`.
# GSD TASK-207 (0.4.2): kazde domyslene jmeno se zapise do $script:CopyGuessDir (jmeno -> adresar, pod ktery ho sonda pridala).
# Cte ho smycka "adresar neznamy" na konci Get-CopyWriteTarget (S042-N3) a zprava zamitnuti ("odhad", S042-N2).
function Reset-CopyGuess {
    $script:CopyGuessDir = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
    $script:CopyFromCmd = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    # adresare sondy za cilem se zastupnym znakem (`"$D/settings.js*"`) - chranene jmeno muze stat v cili, smycka je bere
    $script:CopyGlobDir = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
}
Reset-CopyGuess
function Add-CopyGuess($Out, [string]$Path, [string]$Dir) {
    [void]$Out.Add($Path)
    if (-not $script:CopyGuessDir.ContainsKey($Path)) { $script:CopyGuessDir[$Path] = $Dir }
}
function Add-ProtectedChildProbe($Out, [string]$Dir, [bool]$Deep = $false) {
    $d = ([string]$Dir).TrimEnd('/', '\')
    if ($d -eq '') { $d = '.' }
    foreach ($p in $script:ProtectedChildProbe) { Add-CopyGuess $Out ($d + '/' + $p) $d }
    if ($Deep -and (Test-RootOrHomeDir $d)) { foreach ($p in $script:AncestorProbe) { Add-CopyGuess $Out ($d + '/' + $p) $d } }
}
# Je jmeno domyslene (ne z prikazu)? Plati pro posledni volani Get-CopyWriteTarget.
function Test-CopyGuess([string]$Path) {
    return ($script:CopyGuessDir.ContainsKey($Path) -and -not $script:CopyFromCmd.Contains($Path))
}
# A117-N23: zastupne znaky Bash i PowerShellu - `*`, `?`, `[...]`, Bash `{a,b}`.
$script:GlobCharPattern = '[\*\?\[\]\{\}]'
# Adresar pred prvnim segmentem se zastupnym znakem (`.claude/settings.js*` -> `.claude`, `.cl*/x` -> `.`).
function Get-GlobFreeParent([string]$Path) {
    $segs = @((([string]$Path) -replace '\\', '/').Split('/'))
    $keep = New-Object System.Collections.ArrayList
    foreach ($g in $segs) { if ($g -match $script:GlobCharPattern) { break }; [void]$keep.Add($g) }
    $parent = ($keep -join '/')
    if ($parent -eq '') { $parent = '.' }
    return $parent
}

function Get-CopyWriteTarget($Argv, [string]$Exe) {
    $out = New-Object System.Collections.ArrayList
    Reset-CopyGuess
    # A117-N26: `-Recurse:$false` NENI rekurze - Expand-ColonParameter by `:$false` zahodil a zbyl by `-Recurse`.
    $Tokens = New-Object System.Collections.ArrayList
    foreach ($x in $Argv) {
        if ([string]$x -match '^(?i)-[a-z]+:\$false$') { [void]$Tokens.Add([string]$x); continue }
        foreach ($y in (Expand-ColonParameter @([string]$x))) { [void]$Tokens.Add([string]$y) }
    }
    # Z117-Q27 = B (A117-N17): cil sestaveny `Join-Path` (`Copy-Item x (Join-Path .claude settings.json)`) se slozi
    # do jednoho tokenu (`.claude/settings.json`); promenna v nem zustane textem (`$root/.claude/settings.json`).
    $joined = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $Tokens.Count; $i++) {
        $x = [string]$Tokens[$i]
        if ($x -match '^(?i)\$?\(join-path\s+(.+)\)$') { $x = '(Join-Path'; $inlineRest = $Matches[1] } else { $inlineRest = $null }
        if ($x -match '^(?i)\$?\(join-path$') {
            $parts = New-Object System.Collections.ArrayList
            $pieces = New-Object System.Collections.ArrayList
            if ($null -ne $inlineRest) { foreach ($q in (Split-Arguments $inlineRest)) { [void]$pieces.Add([string]$q) }; [void]$pieces.Add(')') }
            $k = $i + 1
            if ($null -eq $inlineRest) { while ($k -lt $Tokens.Count) { [void]$pieces.Add([string]$Tokens[$k]); if (([string]$Tokens[$k]).EndsWith(')')) { $k++; break }; $k++ } }
            foreach ($y in $pieces) {
                $y = [string]$y
                if ($y.EndsWith(')')) { $y = $y.Substring(0, $y.Length - 1) }
                $y = $y.Trim("'").Trim('"')
                if ($y -eq '' -or $y -match '^(?i)-(path|childpath|additionalchildpath|resolve)$') { continue }
                [void]$parts.Add($y)
            }
            [void]$joined.Add((($parts | ForEach-Object { ([string]$_).TrimEnd('/', '\') }) -join '/'))
            if ($null -eq $inlineRest) { $i = $k - 1 }
            continue
        }
        [void]$joined.Add($x)
    }
    $Tokens = $joined
    # A117-N23: zdroj, jehoz jmeno nejde urcit - vyraz `(...)`, `$(...)`, `@(...)`, promenna `$x`.
    $exprSource = $false
    # Z117-Q27 = B (A117-N17): `dd of=<soubor>`, `New-Item <cesta>` (i `-ItemType SymbolicLink|HardLink|Junction`),
    # `mklink <odkaz> <cil>` (cmd) zapisuji cestu, ktera v jejich argumentech stoji.
    if ($Exe -eq 'dd') {
        foreach ($x in $Tokens) { if ([string]$x -match '^of=(.+)$') { [void]$out.Add($Matches[1]) } }
        return ,@($out)
    }
    if ($Exe -eq 'new-item' -or $Exe -eq 'ni') {
        $nPath = New-Object System.Collections.ArrayList
        $nName = $null
        for ($i = 1; $i -lt $Tokens.Count; $i++) {
            $t = [string]$Tokens[$i]
            if ($t -match '^(?i)-(p|pa|pat|path|literalpath|lp|pspath)$') { if (($i + 1) -lt $Tokens.Count) { [void]$nPath.Add([string]$Tokens[$i + 1]); $i++ }; continue }
            if ($t -match '^(?i)-(n|na|nam|name)$') { if (($i + 1) -lt $Tokens.Count) { $nName = [string]$Tokens[$i + 1]; $i++ }; continue }
            if ($t -match '^(?i)-(i|it|ite|item|itemt|itemty|itemtyp|itemtype|type|v|va|val|valu|value|target|ta|tar|targ|targe|credential|cr|cre|cred)$') { $i++; continue }
            if ($t.StartsWith('-')) { continue }
            [void]$nPath.Add((Remove-GroupingParen $t))
        }
        if ($nPath.Count -eq 0) { $nPath.Add('.') | Out-Null }
        foreach ($np in $nPath) { [void]$out.Add($(if ($null -ne $nName) { ([string]$np).TrimEnd('/', '\') + '/' + $nName } else { [string]$np })) }
        return ,@($out)
    }
    if ($Exe -eq 'mklink') {
        for ($i = 1; $i -lt $Tokens.Count; $i++) {
            $t = [string]$Tokens[$i]
            if ($t -match '^/[A-Za-z]$') { continue }
            [void]$out.Add($t); break
        }
        return ,@($out)
    }
    $isRobo = ($Exe -eq 'robocopy')
    $isRename = ($script:RenameExe -contains $Exe)
    if (-not $isRobo -and -not $isRename -and $script:CopyMoveExe -notcontains $Exe) { return ,@($out) }
    $winSwitch = ($isRobo -or $Exe -eq 'xcopy' -or $Exe -eq 'copy' -or $Exe -eq 'move' -or $Exe -eq 'ren')
    $positional = New-Object System.Collections.ArrayList
    $posExpr = New-Object System.Collections.ArrayList
    $sources = New-Object System.Collections.ArrayList
    $targetDirs = New-Object System.Collections.ArrayList
    $dest = $null
    $newName = $null
    $recursive = $false
    $n = $Tokens.Count
    for ($i = 1; $i -lt $n; $i++) {
        $rawTok = [string]$Tokens[$i]
        $t = Remove-GroupingParen $rawTok
        if ($t -eq '') { continue }
        if ($t -match '^(?i)-des[a-z]*$') { if (($i + 1) -lt $n) { $dest = Remove-GroupingParen ([string]$Tokens[$i + 1]); $i++ }; continue }
        if ($isRename -and $t -match '^(?i)-new[a-z]*$') { if (($i + 1) -lt $n) { $newName = [string]$Tokens[$i + 1]; $i++ }; continue }
        if ($t -ceq '-t' -or $t -match '^(?i)--target-directory$') { if (($i + 1) -lt $n) { [void]$targetDirs.Add([string]$Tokens[$i + 1]); $i++ }; continue }
        if ($t -match '^(?i)--target-directory=(.+)$') { [void]$targetDirs.Add($Matches[1]); continue }
        if ($t -match '^(?i)-(path|literalpath|lp|pspath)$') {
            if (($i + 1) -lt $n) {
                $v = [string]$Tokens[$i + 1]
                if ($v -match '^[\(\$@]') { $exprSource = $true }
                [void]$sources.Add($v); $i++
            }
            continue
        }
        if ($t -match '^(?i)-(filter|include|exclude|credential|tosession|fromsession|suffix|backup)$') { $i++; continue }
        if ($script:ToolName -eq 'PowerShell' -and $t -match '^(?i)-(fi(l(t(e(r)?)?)?)?|inc(l(u(d(e)?)?)?)?|ex(c(l(u(d(e)?)?)?)?)?)$') { $i++; continue }
        if ($t -match '^(?i)-rec[a-z]*$' -or $t -match '^(?i)--(recursive|archive)$') { $recursive = $true; continue }
        # A117-N17: prepinace s hodnotou u `install` a `rsync` - hodnota neni zdroj ani cil.
        if ($Exe -eq 'install' -and $t -cmatch '^(-m|-o|-g|-S|--mode|--owner|--group|--suffix)$') { $i++; continue }
        if ($Exe -eq 'rsync' -and $t -cmatch '^(-e|-f|-T|-M|--rsh|--exclude|--include|--filter|--files-from|--exclude-from|--include-from|--chmod|--chown|--rsync-path|--temp-dir|--backup-dir|--suffix|--password-file|--port|--bwlimit|--timeout|--log-file|--compare-dest|--copy-dest|--link-dest)$') { $i++; continue }
        # A117-N22: PowerShell bere kazdou jednoznacnou zkratku parametru - `-r`, `-re`, ... `-Recurse` (zmerila Amber, 5.1 i 7.6).
        if ($script:ToolName -eq 'PowerShell' -and $t -match '^(?i)-r(e(c(u(r(s(e)?)?)?)?)?)?$') { $recursive = $true; continue }
        # GNU shluk kratkych prepinacu (`-r`, `-R`, `-a`, `-rf`) jen v Bash nastroji - v PowerShellu je `-Force` parametr.
        if ($script:ToolName -ne 'PowerShell' -and $t -cmatch '^-[a-zA-Z]{1,10}$' -and $t -cmatch '[rRa]') { $recursive = $true; continue }
        if ($t.StartsWith('-')) { continue }
        if ($winSwitch -and $t -match '^/[A-Za-z][A-Za-z0-9]{0,5}(:.*)?$') {
            if ($t -match '^(?i)/(e|s|mir)$') { $recursive = $true }
            continue
        }
        # GSD TASK-207 (0.4.2, S042-N5): vyraz / promenna v POZICNIM argumentu zdroj neznamym dela jen tehdy, kdyz se ten
        # argument stane ZDROJEM - do 0.4.1 i cil (`Copy-Item a.txt "$s-a.txt"` mel "neznamy zdroj"). Rozhodne se nize, az je
        # jasne, ktery pozicni je cil (posledni, ne-li `-Destination` / `-t`).
        [void]$posExpr.Add([bool]($rawTok -match '^[\(\$@]'))
        [void]$positional.Add($t)
    }
    if ($isRename) {
        # Prejmenovani beze zmeny proti 0.4.1: vyraz v kteremkoli pozicnim argumentu = adresar zdroje neznamy.
        if ($posExpr -contains $true) { $exprSource = $true }
        # Rename-Item <cesta> <nove jmeno>: cil = adresar zdroje + nove jmeno (nove jmeno je jen jmeno, ne cesta).
        $src = if ($sources.Count -gt 0) { [string]$sources[0] } elseif ($positional.Count -gt 0) { [string]$positional[0] } else { '' }
        if ($null -eq $newName) {
            $rest = @(if ($sources.Count -gt 0) { $positional } else { $positional | Select-Object -Skip 1 })
            if ($rest.Count -gt 0) { $newName = [string]$rest[0] }
        }
        if ($null -eq $newName) { return ,@($out) }
        if ($src -eq '' -or $exprSource) {
            # A117-N23: `Get-Item .claude\x.json | Rename-Item -NewName settings.json` - adresar zdroje neznamy (roura,
            # vyraz): fail-closed - nove jmeno se zkusi ve vsech chranenych adresarich.
            # `hooks/config/` chrani KAZDE jmeno - tam jen jmena, ktera plugin opravdu nese (jinak by se ptala kazda roura do Rename-Item).
            foreach ($pd in @('.claude', '.claude/plugins/_/hooks')) { Add-CopyGuess $out ($pd + '/' + $newName) $pd }
            if ($script:ProtectedChildProbe -contains ([string]$newName).ToLowerInvariant()) { Add-CopyGuess $out ('.claude/plugins/_/hooks/config/' + $newName) '.claude/plugins/_/hooks/config' }
            Add-ProtectedChildProbe $out $newName
            return ,@($out)
        }
        $s2 = ($src -replace '\\', '/').TrimEnd('/')
        $dir = if ($s2.Contains('/')) { $s2.Substring(0, $s2.LastIndexOf('/')) } else { '' }
        $renamed = $(if ($dir -ne '') { $dir + '/' + $newName } else { $newName })
        [void]$out.Add($renamed)
        # zdroj muze byt adresar (`Rename-Item cfg .claude`) - jeho obsah se ocitne pod novym jmenem (A117-N15)
        Add-ProtectedChildProbe $out $renamed
        return ,@($out)
    }
    $targets = New-Object System.Collections.ArrayList
    if ($isRobo) {
        if ($positional.Count -lt 2) { return ,@($out) }
        $dst = [string]$positional[1]
        [void]$out.Add($dst)
        $exactFiles = $true
        if ($positional.Count -lt 3) { $exactFiles = $false }
        for ($k = 2; $k -lt $positional.Count; $k++) {
            $f = [string]$positional[$k]
            if ($f -match $script:GlobCharPattern) { $exactFiles = $false } else { [void]$out.Add($dst.TrimEnd('/', '\') + '/' + $f) }
        }
        if (-not $exactFiles -or $recursive) { Add-ProtectedChildProbe $out $dst $recursive }
        return ,@($out)
    }
    if ($null -ne $dest) {
        [void]$targets.Add($dest)
        for ($k = 0; $k -lt $positional.Count; $k++) { [void]$sources.Add($positional[$k]); if ($posExpr[$k]) { $exprSource = $true } }
    } elseif ($targetDirs.Count -gt 0) {
        for ($k = 0; $k -lt $positional.Count; $k++) { [void]$sources.Add($positional[$k]); if ($posExpr[$k]) { $exprSource = $true } }
    } elseif ($positional.Count -ge 2 -or ($positional.Count -ge 1 -and $sources.Count -gt 0)) {
        [void]$targets.Add($positional[$positional.Count - 1])
        for ($k = 0; $k -lt $positional.Count - 1; $k++) { [void]$sources.Add($positional[$k]); if ($posExpr[$k]) { $exprSource = $true } }
    } elseif ($posExpr -contains $true) {
        # jediny pozicni bez cile (`cp "$S"`) - jako do 0.4.1
        $exprSource = $true
    }
    foreach ($tg in $targets) { [void]$out.Add([string]$tg); [void]$script:CopyFromCmd.Add([string]$tg) }
    $dirs = @($targets) + @($targetDirs)
    # A117-N15 (adresarovy zdroj bez prepinace rekurze): `mv` / `move` / `Move-Item` presune adresar cely (`mv src/.claude .`,
    # `mv cfg .claude`, kdyz `.claude` neexistuje); `xcopy cfg .claude` zkopiruje obsah `cfg` primo do cile. `cp` / `Copy-Item`
    # bez rekurze adresar neprenese - tam rozhoduje jen rekurze.
    $isMove = ($script:MoveExe -contains $Exe)
    foreach ($d in $dirs) {
        # A117-N23 (a N62): cil se zastupnym znakem (`cp x.json .claude/settings.js*`) - shell / PowerShell ho rozvine na
        # existujici soubor; sonduje se adresar pred prvnim segmentem se zastupnym znakem.
        if (([string]$d) -match $script:GlobCharPattern) {
            $gp = Get-GlobFreeParent ([string]$d)
            $dn = (([string]$d) -replace '\\', '/').TrimEnd('/')
            $leafParent = $(if ($dn.Contains('/')) { $dn.Substring(0, $dn.LastIndexOf('/')) } else { '.' })
            $gpDir = ([string]$gp).TrimEnd('/', '\'); if ($gpDir -eq '') { $gpDir = '.' }
            [void]$script:CopyGlobDir.Add($gpDir)
            # zastupny znak jen v listu (`.claude/settings.js*`) = soubor v tom adresari; vys (`.cl*/x`) = i podadresar
            Add-ProtectedChildProbe $out $gp ($recursive -or $isMove -or $gp -ne $leafParent)
            continue
        }
        # A117-N23: zdroj z roury (`Get-ChildItem cfg | Copy-Item -Destination .claude`) nebo vyraz = jmena neznama.
        # $namesUnknown = jmena toho, co v cili vznikne, nejdou urcit (obsah adresare, glob, roura, vyraz) - jen tehdy ma
        # smysl sonda `.claude/...` pod korenem projektu / domovem (N24); `cp -r src .` vytvori `./src`, nic jineho.
        $namesUnknown = ($Exe -eq 'xcopy' -or $exprSource -or $sources.Count -eq 0)
        $unknown = ($recursive -or $namesUnknown)
        if ($isMove -and ((([string]$d) -replace '\\', '/').TrimEnd('/') -match '(^|/)(\.claude|hooks|config)$')) { $unknown = $true }
        foreach ($s in $sources) {
            # A117-N17: `rsync cfg/ .claude/` kopiruje OBSAH `cfg` - jmena neznama.
            if ($Exe -eq 'rsync' -and ([string]$s) -match '[/\\]$') { $unknown = $true; $namesUnknown = $true; continue }
            $leaf = (([string]$s) -replace '\\', '/').TrimEnd('/')
            $leaf = $leaf.Substring($leaf.LastIndexOf('/') + 1)
            # Zdroj se zastupnym znakem se neskladani doslova (`/tmp/x/*.pem` by z dotazu `cp *.pem /tmp/x` udelal
            # `deny`, CI 37844345253); jeho jmena ale neznamo -> sonda chranenych jmen v cili (A117-N15).
            if ($leaf -match $script:GlobCharPattern -or $leaf -eq '.' -or $leaf -eq '') { $unknown = $true; $namesUnknown = $true; continue }
            $composed = ([string]$d).TrimEnd('/', '\') + '/' + $leaf
            [void]$out.Add($composed)
            [void]$script:CopyFromCmd.Add($composed)
            # rekurzivni kopie adresare `x` do `d` vytvori `d/x/...` - sonda i tam (`cp -r src/.claude .`)
            if ($recursive -or $isMove) { Add-ProtectedChildProbe $out $composed }
        }
        if ($unknown) { Add-ProtectedChildProbe $out ([string]$d) ($namesUnknown -and ($recursive -or $isMove)) }
    }
    # A117-N17 / N23: cil, jehoz adresar je promenna nebo vyraz (`Copy-Item x (Join-Path $d settings.json)`,
    # `cp settings.json $D/`), se chranenym jmenem - adresar neznamy, fail-closed: jmeno se zkusi v chranenych adresarich.
    # GSD TASK-207 (0.4.2, S042-N3, N12): jen jmena Z PRIKAZU (cil a slozene `<cil>/<list zdroje>`) a domyslena jmena pod
    # adresarem sondy, jehoz posledni cast je `hooks`, `config` nebo `.claude` (bez ohledu na velikost pismen) - tam viditelna
    # cast cile chraneny adresar JE (`"$D/hooks"`) - a pod adresarem pred zastupnym znakem cile (`"$D/settings.js*"`). Do 0.4.1 smycka sla i pres odhady pod libovolnym cilem, takze odhad
    # `$s-a.txt/settings.json` pridal `.claude/settings.json` (B1, B2, B4) a cil jen v promenne (`cp -r cfg/. "$D"`) byl deny -
    # od 0.4.2 ticho (ZSIN-Q1 = B, README omezeni 25). Pridana jmena jsou odhad (zprava).
    foreach ($w in @($out)) {
        $ws = [string]$w
        if (-not $script:CopyFromCmd.Contains($ws)) {
            if (-not $script:CopyGuessDir.ContainsKey($ws)) { continue }
            $gdRaw = [string]$script:CopyGuessDir[$ws]
            $gd = ($gdRaw -replace '\\', '/').TrimEnd('/')
            # /code-review kolo 2 CR-9: KTERAKOLI viditelna cast adresare sondy (ne jen posledni) - `"$D/hooks/."`,
            # `"$D/hooks/config/.."` maji posledni cast `.` / `..`. Hranice AOPT-O39: viditelne hooks / config / .claude = deny.
            $gsegs = @($gd.ToLowerInvariant().Split('/'))
            $gVisible = @($gsegs | Where-Object { @('hooks', 'config', '.claude') -contains $_ }).Count -gt 0
            if (-not $gVisible -and -not $script:CopyGlobDir.Contains($gdRaw)) { continue }
        }
        $wn = $ws -replace '\\', '/'
        if (-not ($wn.Contains('$') -or $wn.StartsWith('(') -or $wn.Contains('%'))) { continue }
        $wl = $wn.TrimEnd('/'); $wl = $wl.Substring($wl.LastIndexOf('/') + 1).ToLowerInvariant()
        if ($script:ProtectedChildProbe -notcontains $wl) { continue }
        foreach ($pd in @('.claude', '.claude/plugins/_/hooks', '.claude/plugins/_/hooks/config')) { Add-CopyGuess $out ($pd + '/' + $wl) $pd }
    }
    return ,@($out)
}

function Get-PathCandidate([string]$Command, $Config = $null) {
    $out = New-Object System.Collections.ArrayList
    $sec = $null
    if ($null -ne $Config) { $sec = Get-Field $Config 'secrets' }
    $pathCommands  = @(Get-Field $sec 'pathCommands' $script:PathReadCommandsFallback)
    $writeCommands = @(Get-Field $sec 'writeCommands' $script:WriteCommandsFallback)
    $protectedLower = @(@(Get-Field $sec 'protectedBaseNames' @()) | ForEach-Object { ([string]$_).ToLowerInvariant() })

    # Hodnoty, ktere v prikazu stoji V UVOZOVKACH. Shell v nich glob nerozvine
    # (a PowerShell retezec negloboval nikdy), takze u nich zastupny znak neznamena
    # "neznamy cil" - je to obycejny text.
    $quoted = New-Object System.Collections.Generic.HashSet[string]

    # (a) Nalez Metis 23/24: cesta muze byt LITERAL uvnitr vyrazu
    # (`[IO.File]::ReadAllText('.env')`, `python -c "open('.env')"`). Retezec v uvozovkach
    # je kandidat, kdyz vypada jako cesta (uzky test) - `"SelectOption.Key"` uz ne.
    # Dva NEZAVISLE prubehy, ne jedna alternace: `python -c "open('.env')"` ma jednoduche
    # uvozovky UVNITR dvojitych, a jedna alternace by vnejsi retezec spotrebovala
    # a vnitrni uz nenasla.
    foreach ($pattern in @('"([^"]{1,260})"', '''([^'']{1,260})''')) {
        foreach ($m in [regex]::Matches($Command, $pattern)) {
            $value = $m.Groups[1].Value
            if ($value -eq '') { continue }
            [void]$quoted.Add($value)
            if (Test-PathLikeStrict $value $protectedLower) {
                [void]$out.Add(@{ Value = $value; AllowGlob = $false; IsWrite = $false })
            }
        }
    }

    # Z117-Q27 = B (A117-N17): `[IO.File]::Copy|Move|Replace('<zdroj>', '<cil>')` a `WriteAll*` / `AppendAll*` /
    # `Create*` / `OpenWrite('<cil>')` (i `[System.IO.File]`) ZAPISUJI cil - do 0.3.0 byl literal jen ctenim
    # (pruchod (a) vyse), takze `[IO.File]::Copy('x.json', '.claude\settings.json', $true)` mlcel.
    $q = '(?:''([^'']*)''|"([^"]*)")'
    foreach ($m in [regex]::Matches($Command, '(?i)\[(?:system\.)?io\.file\]::(copy|move|replace)\s*\(\s*' + $q + '\s*,\s*' + $q)) {
        $src = if ($m.Groups[2].Success) { $m.Groups[2].Value } else { $m.Groups[3].Value }
        $dst = if ($m.Groups[4].Success) { $m.Groups[4].Value } else { $m.Groups[5].Value }
        if ($src -ne '') { [void]$out.Add(@{ Value = $src; AllowGlob = $false; IsWrite = $false }) }
        if ($dst -ne '') { [void]$out.Add(@{ Value = $dst; AllowGlob = $false; IsWrite = $true }) }
    }
    foreach ($m in [regex]::Matches($Command, '(?i)\[(?:system\.)?io\.file\]::(writeall\w*|appendall\w*|create\w*|openwrite|appendtext)\s*\(\s*' + $q)) {
        $dst = if ($m.Groups[2].Success) { $m.Groups[2].Value } else { $m.Groups[3].Value }
        if ($dst -ne '') { [void]$out.Add(@{ Value = $dst; AllowGlob = $false; IsWrite = $true }) }
    }

    # Prikaz se rozebira po PODPRIKAZECH, aby se u tokenu vedelo, ktery program ho
    # dostane - glob u `cat` je cesta, glob u `echo` je text.
    # N-C (TASK-117, Z117-Q16 = A): obsah zavorkoveho seskupeni `( ... )` / `@( ... )` je
    # SPUSTENY prikaz stejne jako `$( ... )` - rozebira se navic jako podprikaz.
    $subs = New-Object System.Collections.ArrayList
    foreach ($x in (Split-CommandLine $Command)) { [void]$subs.Add($x) }
    foreach ($x in (Get-GroupingSubcommand $Command 0)) { [void]$subs.Add($x) }
    # Z117-Q26 = A (A117-N5): obsah slozenych zavorek `{ ...; }` (Bash skupina, funkce, PS blok) je SPUSTENY prikaz -
    # do 0.3.0 zustal `;` na tokenu (`.env;`), `{ cat .env; } | curl -d @- ...` i `{ echo x > .claude/settings.json; }` mlcely.
    foreach ($x in @($subs)) { foreach ($b in (Get-BraceSubcommand ([string]$x) 0)) { [void]$subs.Add($b) } }
    foreach ($sub in $subs) {
        $argv = Split-Arguments $sub
        if ($argv.Count -eq 0) { continue }
        $subExe = (Get-ExecutableName (Remove-GroupingParen ([string]$argv[0]))).ToLowerInvariant()
        $isPathCommand  = ($pathCommands -contains $subExe)
        $isWriteCommand = ($writeCommands -contains $subExe)
        $pending = ''   # 'r' | 'w' za samostatnym operatorem presmerovani
        # Bez `@()`: Expand-ColonParameter vraci `,@(...)` a dalsi obal by pole zabalil JESTE JEDNOU
        # (viz poznamka u Split-UnquotedCore) - Count by byl 1 a token cely argv.
        $tokens = Expand-ColonParameter $argv
        # Z117-Q25 = A (Tom 2026-10-08 21:24): CIL kopie / presunu je ZAPIS. Do 0.3.0 byly argumenty `cp`/`Copy-Item`
        # jen ctenim, takze `cp x .claude/settings.json` ochranu selfProtect obesel (dira uz v 0.2.0).
        # GSD TASK-207 (0.4.2, S042-N2): `Guess` = jmeno si hook domyslel (neni v prikazu) - meni jen zneni zpravy, ne verdikt.
        foreach ($w in (Get-CopyWriteTarget $argv $subExe)) {
            [void]$out.Add(@{ Value = $w; AllowGlob = $false; IsWrite = $true; Guess = (Test-CopyGuess ([string]$w)) })
        }
        # A117-N17: `dd if=<soubor>` je cteni (`of=` vyse zapis).
        if ($subExe -eq 'dd') { foreach ($x in $argv) { if ([string]$x -match '^if=(.+)$') { [void]$out.Add(@{ Value = $Matches[1]; AllowGlob = $false; IsWrite = $false }) } } }
        for ($ti = 0; $ti -lt $tokens.Count; $ti++) {
            # N-C (TASK-117, Z117-Q16 = A): do 0.2.0 nesl token zavorku seskupeni
            # (`Get-Content (Get-ChildItem <soubor>)` -> `<soubor>)`), zadny vzor ho nechranil
            # a soubor se secrets se precetl BEZ dotazu. S mezerou (`( Get-ChildItem x )`) to
            # deny bylo. Zavorka seskupeni do cesty nepatri - strhne se.
            $token = Remove-GroupingParen ([string]$tokens[$ti])
            if ($token -eq '') { continue }

            # (P1) samostatny operator: `>`, `>>`, `<`, `2>`, `&>`, `*>`, `>|`
            if ($token -match '^[\d*&]*(>>|>|<)\|?$') {
                $pending = if ($token.Contains('>')) { 'w' } else { 'r' }
                continue
            }
            if ($pending -ne '') {
                $direction = $pending
                $pending = ''
                if ($token.StartsWith('&')) { continue }   # `2>&1`, `>&2` - deskriptor, ne soubor
                if (Test-PathLikeBroad $token) {
                    [void]$out.Add(@{ Value = $token; AllowGlob = $false; IsWrite = ($direction -eq 'w') })
                }
                continue
            }
            # (P1) slepene presmerovani (Nalez Metis 22: `cat<.env`; N-H3: `2>/dev/null`)
            $glued = [regex]::Match($token, '^(.*?)([\d*&]*)(>>|>|<)\|?(.*)$')
            $t = $token
            if ($glued.Success) {
                $t = $glued.Groups[1].Value
                $target = $glued.Groups[4].Value
                $direction = if ($glued.Groups[3].Value.Contains('>')) { 'w' } else { 'r' }
                if ($target -eq '') { $pending = $direction }
                elseif (-not $target.StartsWith('&') -and (Test-PathLikeBroad $target)) {
                    [void]$out.Add(@{ Value = $target; AllowGlob = $false; IsWrite = ($direction -eq 'w') })
                }
                if ($t -eq '') { continue }
            }
            if ($ti -eq 0 -and $t -eq $token) { continue }   # jmeno prikazu neni cesta

            # N-D (TASK-117, nalez councilu Codex, Z117-Q16 = A): `@<cesta>` je u curl
            # (a obdobnych nastroju) "obsah souboru" - `curl -d @<soubor>`, `--data-binary
            # @<soubor>`, `-F f=@<soubor>`. Token zacinal `@`, kandidatem cesty nebyl, a soubor
            # se secrets odesel na sit BEZ dotazu. Hodnota za `@` (i za `jmeno=@`) je cesta
            # v pozici cteni; `;type=...` za ni je parametr formulare. Splatting `@args`,
            # `@{...}`, `@(...)` a revize `HEAD@{1}` timhle tvarem nejsou (`@` nestoji na
            # zacatku nebo hodnota neprojde sirokym testem cesty).
            # CR-P5 (/code-review): i slepeny kratky prepinac `-d@<soubor>`, `-Ff=@<soubor>`; kolo 2: i shluk
            # prepinacu `-sd@<soubor>`, `-sSd@<soubor>` (curl ho cte jako `-s -S -d @<soubor>`).
            # Z117-Q26 = A (A117-N7): curl `--data-urlencode name@<soubor>` a `--variable name@<soubor>` (i `=`-tvar)
            # ctou soubor i tehdy, kdyz `@` nestoji na zacatku hodnoty.
            if ($subExe -eq 'curl') {
                $prevTok = if ($ti -gt 0) { [string]$tokens[$ti - 1] } else { '' }
                $urlVal = $null
                if ($prevTok -match '^--(data-urlencode|variable)$') { $urlVal = $t }
                elseif ($t -match '^--(data-urlencode|variable)=(.+)$') { $urlVal = $Matches[2] }
                if ($null -ne $urlVal) {
                    $um = [regex]::Match($urlVal, '^[^@=]*=?@([^@;]+)')
                    if (-not $um.Success) { $um = [regex]::Match($urlVal, '^[^@]*@([^@;]+)') }
                    if ($um.Success -and (Test-PathLikeBroad $um.Groups[1].Value)) {
                        [void]$out.Add(@{ Value = $um.Groups[1].Value; AllowGlob = $false; IsWrite = $false })
                        continue
                    }
                }
            }
            $at = [regex]::Match($t, '^(?:-{1,2}[A-Za-z][A-Za-z0-9-]*=|-[A-Za-z]+)?(?:[A-Za-z0-9_.\-]*=)?@([^@{(;][^;]*)')
            if ($at.Success) {
                $atPath = $at.Groups[1].Value
                if (Test-PathLikeBroad $atPath) {
                    [void]$out.Add(@{ Value = $atPath; AllowGlob = $false; IsWrite = $false })
                }
                continue
            }

            # (P2) hodnota prepinace `--opt=hodnota`
            if ($t.StartsWith('-')) {
                $eq = $t.IndexOf('=')
                if ($eq -lt 0) { continue }
                $t = $t.Substring($eq + 1)
                if ($t -ne '' -and (Test-PathLikeBroad $t)) {
                    [void]$out.Add(@{ Value = $t; AllowGlob = $false; IsWrite = $false })
                }
                continue
            }
            # git show <ref>:<cesta>  (ale ne disk C:\...)
            if ($t -notmatch '^[A-Za-z]:[\\/]' -and $t -match '^[^/\\]+:[^\\/:]') {
                $t = $t.Substring($t.LastIndexOf(':') + 1)
            }
            if ($t -eq '') { continue }

            if ($isPathCommand) {
                # (P3) Nalez Metis 2: `Get-Content id_rsa` - hole jmeno bez lomitka a bez tecky
                # na zacatku se drive kandidatem nestalo. Glob se vyhodnoti jen u NEUVOZENEHO
                # tokenu (nalez N26).
                if (Test-PathLikeBroad $t) {
                    [void]$out.Add(@{ Value = $t; AllowGlob = (-not $quoted.Contains($t)); IsWrite = $false })
                }
                continue
            }
            if ($isWriteCommand) {
                # (P4) `tee x`, `Set-Content x`, `Out-File x` - cil je zapis
                if (Test-PathLikeBroad $t) {
                    [void]$out.Add(@{ Value = $t; AllowGlob = $false; IsWrite = $true })
                }
                continue
            }
            # (P5) jiny prikaz: jen token, ktery vypada jako cesta
            if (Test-PathLikeStrict $t $protectedLower) {
                [void]$out.Add(@{ Value = $t; AllowGlob = $false; IsWrite = $false })
            }
        }
    }
    return ,@($out)
}

# Z117-Q23 = A (c) (Tom 2026-10-08): `Get-ChildItem Env: | Where-Object Name -like 'GSD_TEST*' | Select-Object
# -ExpandProperty Name` vypise jen JMENA promennych - do 0.2.0 dotaz `envDump`, jako by vypisoval hodnoty.
# Statement mlci, kdyz vypis prostredi tece JEN do filtru podle jmena a konci projekci na jmeno (nebo poctem);
# filtr podle hodnoty, skript-blok, cokoli dalsiho nebo vypis bez projekce = envDump jako dosud.
function Test-EnvNamesOnly([string]$Statement) {
    $stages = @(Split-Pipe $Statement)
    if ($stages.Count -lt 2) { return $false }
    if (([string]$Statement).Contains('{') -or ([string]$Statement).Contains('$')) { return $false }
    $a0 = Split-Arguments ([string]$stages[0])
    if ($a0.Count -ne 2) { return $false }
    if (@('get-childitem', 'gci', 'dir', 'ls') -notcontains (Get-ExecutableName $a0[0])) { return $false }
    if ([string]$a0[1] -notmatch '^env:[\\/*]*$') { return $false }
    for ($i = 1; $i -lt $stages.Count; $i++) {
        $a = Split-Arguments ([string]$stages[$i])
        if ($a.Count -eq 0) { return $false }
        $exe = ([string]$a[0]).ToLowerInvariant()
        $last = ($i -eq $stages.Count - 1)
        if (-not $last) {
            if (@('where-object', 'where', '?') -contains $exe -and $a.Count -eq 4 -and [string]$a[1] -ieq 'Name' -and
                [string]$a[2] -match '^(?i)-(c|i)?(like|notlike|match|notmatch|eq|ne)$') { continue }
            if (@('sort-object', 'sort') -contains $exe -and ($a.Count -eq 1 -or ($a.Count -eq 2 -and [string]$a[1] -ieq 'Name'))) { continue }
            return $false
        }
        if (@('select-object', 'select') -contains $exe) {
            $rest = @($a | Select-Object -Skip 1 | ForEach-Object { ([string]$_).ToLowerInvariant() })
            return (($rest -join ' ') -match '^(-expandproperty |-property )?name$')
        }
        if (@('foreach-object', '%', 'foreach') -contains $exe) { return ($a.Count -eq 2 -and [string]$a[1] -ieq 'Name') }
        if (@('measure-object', 'measure') -contains $exe) { return ($a.Count -eq 1) }
        return $false
    }
    return $false
}

function Test-EnvironmentDump([string]$Command) {
    $kept = New-Object System.Collections.ArrayList
    # R2 (/code-review kolo 2): zastineni `measure` / `select` / `%` aliasem nebo funkci v temze prikazu
    # (`Set-Alias measure Format-List; gci env: | measure`) vyjimku rusi - tataz pojistka jako u jmenujicich tvaru.
    $namesOnlyAllowed = -not (Test-NamingDisqualified $Command)
    foreach ($st in @(Split-Statement $Command)) { if (-not ($namesOnlyAllowed -and (Test-EnvNamesOnly $st))) { [void]$kept.Add($st) } }
    $Command = ($kept -join "`n")
    foreach ($sub in (Split-CommandLine $Command)) {
        $argv = Split-Arguments $sub
        if ($argv.Count -eq 0) { continue }
        $exe = Get-ExecutableName $argv[0]
        $rest = @()
        if ($argv.Count -gt 1) { $rest = @($argv[1..($argv.Count - 1)]) }
        $positional = @($rest | Where-Object { -not $_.StartsWith('-') -and -not $_.StartsWith('/') })

        if ($exe -eq 'printenv' -and $positional.Count -eq 0) { return $true }
        if ($exe -eq 'env' -and $positional.Count -eq 0) { return $true }
        if ($exe -eq 'set' -and $rest.Count -eq 0) { return $true }
        # Nalez councilu Metis 2026-09-05: `Get-Content Env:*` je taky vypis celeho
        # prostredi - vzor musi pripustit hvezdicku a seznam cmdletu i cteci cestu,
        # ne jen vypis polozek providera.
        if (@('get-childitem', 'gci', 'dir', 'ls', 'get-item', 'gi',
              'get-content', 'gc', 'cat', 'type') -contains $exe) {
            foreach ($a in $positional) { if ($a -match '^env:[\\/*]*$') { return $true } }
        }
    }
    return $false
}

# ------------------------------------------- polozka 7: prikaz, ktery soubor jen JMENUJE ---
#
# TASK-117 (0.3.0) - Z117-Q1 = A (Tom 2026-09-28), Z117-Q2 = A, Z117-Q3 = A, Z117-Q5 = A (Tom
# 2026-10-01): do 0.2.0 rozhodovala CESTA, ne co s ni prikaz dela, takze `git check-ignore -v
# <soubor prostredi>` nebo `git ls-files .claude/settings.local.json` koncily deny/ask, prestoze
# obsah souboru nikdo necetl. Od 0.3.0 statement, ktery je CELY jednim z uzavreneho vyctu
# jmenujicich tvaru a jehoz vystup NIKAM NETECE, hook do rozboru cest nebere a zapise audit
# `secrets:nameOnly` (bez cesty).
#
# Vycet (Z117-Q5): `git ls-files`, `git check-ignore`, `git ls-tree --name-only`, `Test-Path`,
# `ls` / `dir` / `Get-ChildItem` - kazdy jen s prepinaci z POVOLENE mnoziny daneho programu
# (T117-N2); cokoli mimo ni = jako 0.2.0.
# "Vystup nikam netece" (Z117-Q3): statement nesmi nest rouru, substituci, promennou, blok,
# seskupeni ani presmerovani - dovolene je jen presmerovani stderr do nicoty. Pro jistotu se
# odmita KAZDY z techto znaku kdekoli ve statementu, i v uvozovkach.
# Nalez councilu Codex (K1): jmenujici tvar jde ZASTINIT - Bash `ls() { cat "$@"; }; ls <soubor>`,
# PowerShell `function x { Get-Content @args }; Set-Alias ls x; ls <soubor>`, nebo zmenou PATH.
# Vyjimka proto neplati pro CELY prikaz, ktery definuje funkci nebo alias, meni PATH, nacita
# cizi kod (`source`, dot-source, `Import-Module`), text spousti (`eval`, `iex`) nebo nese
# heredoc. Statement, ktery vyjimku nedostal, se rozebira presne jako v 0.2.0.
$script:NamingDisqualifiers = @(
    '(^|[\s;&|({])(function|filter)\s+[\w:.\-]+',
    '[\w.\-]+\s*\(\s*\)\s*\{',
    '(^|[\s;&|({])(set-alias|new-alias|sal|nal|alias|unalias|hash|enable|source|import-module|ipmo|eval|iex|invoke-expression)(\s|$)',
    '(^|[\s;&|({])\.\s+\S',
    '\bpath\s*\+?=',
    'export\s+path\b',
    '\b(function|alias):',
    '<<'
)

function Test-NamingDisqualified([string]$Command) {
    foreach ($p in $script:NamingDisqualifiers) {
        if ([regex]::IsMatch($Command, $p, 'IgnoreCase')) { return $true }
    }
    return $false
}

function Test-NamingGit($Rest) {
    $i = 0
    $n = $Rest.Count
    while ($i -lt $n) {
        $t = [string]$Rest[$i]
        if ($t -ceq '-C') { if (($i + 1) -ge $n) { return $false }; $i += 2; continue }
        if ($t -ceq '--no-optional-locks' -or $t -ceq '--no-pager') { $i++; continue }
        if ($t -ceq '-c') {
            if (($i + 1) -ge $n) { return $false }
            # Jen `core.quotepath` - `-c alias.*` je jina trida (gate) a jine klice nikdo nezmeril.
            if ([string]$Rest[$i + 1] -notmatch '^core\.quotepath=(true|false|on|off|yes|no|0|1)$') { return $false }
            $i += 2; continue
        }
        break
    }
    if ($i -ge $n) { return $false }
    $sub = [string]$Rest[$i]
    $i++
    $allowed = switch -CaseSensitive ($sub) {
        'ls-files'     { @('--error-unmatch', '-c', '--cached', '-o', '--others', '-i', '--ignored', '--exclude-standard', '--full-name', '-z') }
        'check-ignore' { @('-v', '--verbose', '-n', '--non-matching', '-q', '--quiet', '--no-index', '-z') }
        'ls-tree'      { @('--name-only', '--name-status', '-r', '-d', '-t', '--full-name', '--full-tree', '-z') }
        default        { $null }
    }
    if ($null -eq $allowed) { return $false }
    $nameFlag = $false
    $positional = 0
    $endOpts = $false
    for (; $i -lt $n; $i++) {
        $t = [string]$Rest[$i]
        if (-not $endOpts -and $t -ceq '--') { $endOpts = $true; continue }
        if (-not $endOpts -and $t.StartsWith('-')) {
            if ($allowed -cnotcontains $t) { return $false }
            if ($t -ceq '--name-only' -or $t -ceq '--name-status') { $nameFlag = $true }
            continue
        }
        $positional++
    }
    # `git ls-tree` bez `--name-only` vypise id blobu (M11) a potrebuje prave jeden <tree-ish>.
    if ($sub -ceq 'ls-tree' -and (-not $nameFlag -or $positional -lt 1)) { return $false }
    return $true
}

function Test-NamingPsParams($Rest, $ValueParams, $SwitchParams) {
    $n = $Rest.Count
    for ($i = 0; $i -lt $n; $i++) {
        $t = ([string]$Rest[$i]).ToLowerInvariant()
        if (-not $t.StartsWith('-')) { continue }
        if ($SwitchParams -contains $t) { continue }
        if ($ValueParams.ContainsKey($t)) {
            if (($i + 1) -ge $n) { return $false }
            $v = [string]$Rest[$i + 1]
            if ($ValueParams[$t] -ne '' -and $v -notmatch $ValueParams[$t]) { return $false }
            $i++
            continue
        }
        return $false
    }
    return $true
}

function Test-NamingStatement([string]$Statement, [string]$ToolName) {
    $s = ([string]$Statement).Trim()
    if ($s -eq '') { return $false }
    # stderr do nicoty vystup NEposila dal - jedine dovolene presmerovani
    $s = [regex]::Replace($s, '(?<=^|\s)2>\s*(/dev/null|\$null|nul|&1)(?=\s|$)', ' ', 'IgnoreCase')
    if ($s -match '[|<>$`(){}@;&]') { return $false }
    # typograficke uvozovky jsou v PowerShellu uvozovky; skener je nezna -> radsi nic
    if ($s -match '[^\x20-\x7E\t]') { return $false }
    $argv = Split-Arguments $s
    if ($argv.Count -lt 2) { return $false }
    # Jen hole jmeno programu - `./ls`, `C:\x\git.exe` nebo `X=1 git ...` vycet nejsou.
    if ([string]$argv[0] -notmatch '^[A-Za-z][A-Za-z\-]*(\.exe)?$') { return $false }
    $exe = Get-ExecutableName ([string]$argv[0])
    $rest = @($argv[1..($argv.Count - 1)])
    $isPs = ($ToolName -eq 'PowerShell')
    if ($exe -eq 'git') { return (Test-NamingGit $rest) }
    if ($isPs -and $exe -eq 'test-path') {
        return (Test-NamingPsParams $rest @{ '-path' = ''; '-literalpath' = ''; '-pathtype' = '^(?i)(leaf|container|any)$' } @('-isvalid'))
    }
    if ($isPs -and @('ls', 'dir', 'gci', 'get-childitem') -contains $exe) {
        return (Test-NamingPsParams $rest @{ '-path' = ''; '-literalpath' = ''; '-depth' = '^[0-9]+$' } `
                                    @('-force', '-file', '-directory', '-hidden', '-name', '-recurse'))
    }
    if (-not $isPs -and @('ls', 'dir') -contains $exe) {
        $endOpts = $false
        foreach ($t in $rest) {
            $t = [string]$t
            if ($endOpts -or -not $t.StartsWith('-')) { continue }
            if ($t -ceq '--') { $endOpts = $true; continue }
            if ($t.StartsWith('--')) {
                if (@('--all', '--almost-all', '--directory', '--human-readable', '--color') -ccontains $t) { continue }
                if ($t -cmatch '^--color=(always|auto|never)$') { continue }
                return $false
            }
            if ($t -cnotmatch '^-[1aAdFhlRrStisG]+$') { return $false }
        }
        return $true
    }
    return $false
}

# Rozdeli text (po odstraneni datovych tel heredocu) na statementy, ktere soubor jen jmenuji,
# a zbytek. Zbytek se rozebira beze zmeny proti 0.2.0.
function Split-NamingStatement([string]$Scan, [string]$Command, [string]$ToolName) {
    $named = New-Object System.Collections.ArrayList
    if (Test-NamingDisqualified $Command) { return @{ Rest = $Scan; Named = '' } }
    $keep = New-Object System.Collections.ArrayList
    foreach ($st in @(Split-Statement $Scan)) {
        if (Test-NamingStatement $st $ToolName) { [void]$named.Add($st) } else { [void]$keep.Add($st) }
    }
    if ($named.Count -eq 0) { return @{ Rest = $Scan; Named = '' } }
    return @{ Rest = ($keep -join "`n"); Named = ($named -join "`n") }
}

# ------------------------------------- H-g: jmeno citlive promenne JEN JAKO TEXT ---
#
# TASK-117 H-g (Z117-Q14 = A, Tom 2026-10-07; vycet Z117-Q22 = A, Tom 2026-10-08 = varianta A
# navrhu `01-navrh-allow-list.md` par. 5): do 0.2.0 se `Get-SensitiveEnvName` ptal u KAZDEHO
# vyskytu jmena kdekoli v textu, bez ohledu na uvozovky. Dotaz, ktery zastavil nocni session
# na 7 h, byl `grep -n "^\$env:GSD_E2E_PASSWORD" ...` v Bash nastroji - `\$` v dvojitych
# uvozovkach je doslovny dolar, grep hledal TEXT. Od 0.3.0 hook mlci (audit
# `secrets:nameOnly:envVarText`), kdyz je KAZDY vyskyt citliveho jmena (M22) textem podle
# uzavreneho vyctu:
#   1 Bash  uvnitr '...'                                } vzor grep/egrep/fgrep/rg/git grep:
#   2 Bash  v "..." a kazdy `$` v tom retezci za `\`     } prvni pozicni argument nebo hodnota -e
#   3 PS    uvnitr '...' (i typograficke apostrofy)     } vzor Select-String (-Pattern / prvni
#   4 PS    v "..." a kazdy `$` v tom retezci za `      } pozicni) a nativni grep/rg/git grep
# Zdroj pravidel uvozovani: Bash manual par. Quoting, SC2016, about_Quoting_Rules (PowerShell).
# Podminky (vse ostatni = jako 0.2.0): prikaz je JEDEN statement bez seskupeni, bloku,
# substituce a vstupniho presmerovani; kazdy prepinac programu je z povolene mnoziny (nalez
# councilu Codex K7: `rg --pre=printenv`, `git grep --textconv` text SPUSTI); roura za
# programem jen do programu, ktery nic nespousti (`grep '$X' f.sh | bash` by text z souboru
# rozvinul - zprisneni proti navrhu, faze 2). Pasti uvozovek (T117-N17): jednoduche uvnitr
# dvojitych nejsou uvozovky, v Bash '...' `\` neescapuje, parita escapu, sousedstvi `'x'$X`,
# typograficke uvozovky v PowerShellu - resi je skener nize, ne regex.

$script:EnvPatterns = @(
    '\$env:([A-Za-z_][A-Za-z0-9_]*)',
    # Z117-Q15 + A117-O5: cesta `Env:\X` / `Env:/X` (PowerShell provider) cte hodnotu stejne
    # jako `env:X` - do 0.2.0 chtel vzor za `env:` hned pismeno a obe cesty mlcely.
    '(?:^|[^A-Za-z0-9_])env:[\\/]?([A-Za-z_][A-Za-z0-9_]*)',
    '\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?',
    'getenvironmentvariable\s*\(\s*["'']([^"'']+)["'']',
    '%([A-Za-z_][A-Za-z0-9_]*)%'
)

function Test-SensitiveEnvName([string]$Name, [string]$NamePattern, [string]$CamelPattern) {
    # DVA vzory se DVEMA rezimy - jeden vzor to neumi (nalezy Amber C6 a E5):
    #  - podtrzitkovy zapis IGNORE-CASE, aby chytil i `db_password`;
    #    mnozne cislo jen ZA podtrzitkem, takze `API_KEYS` ano, hole `tokens` ne,
    #  - camelCase CASE-SENSITIVNE, jinak by `monkey` a `keyFile` byly citlive.
    if ([regex]::IsMatch($Name, $NamePattern, 'IgnoreCase')) { return $true }
    if ($CamelPattern -ne '' -and [regex]::IsMatch($Name, $CamelPattern)) { return $true }
    return $false
}

# Vsechny vyskyty citliveho jmena: pozice, delka, jmeno. Poradi = poradi vzoru, pak pozice -
# prvni prvek je tedy tyz, ktery do 0.2.0 vracel Get-SensitiveEnvName (text duvodu se nemeni).
function Get-SensitiveEnvOccurrence([string]$Command, [string]$NamePattern, [string]$CamelPattern) {
    $out = New-Object System.Collections.ArrayList
    foreach ($p in $script:EnvPatterns) {
        foreach ($m in [regex]::Matches($Command, $p, 'IgnoreCase')) {
            $name = $m.Groups[1].Value
            if (-not (Test-SensitiveEnvName $name $NamePattern $CamelPattern)) { continue }
            $start = $m.Index
            $end = $m.Groups[1].Index + $m.Groups[1].Length
            # vzor 2 nese hranicni znak pred `env:` - do vyskytu nepatri
            if ($m.Value.Length -gt 0 -and $Command[$start] -ne '$' -and $Command[$start] -ne '%' -and
                $Command.Substring($start, [Math]::Min(6, $Command.Length - $start)) -inotmatch '^(env:|getenv)') { $start++ }
            [void]$out.Add(@{ Start = $start; End = $end; Name = $name })
        }
    }
    return ,@($out)
}

# Z117-Q15 (Tom 2026-10-07): `printenv NAME` vypise hodnotu jedne promenne - do 0.2.0 se
# Test-EnvironmentDump ptal jen u `printenv` BEZ argumentu.
function Get-PrintenvSensitiveName([string]$Command, [string]$NamePattern, [string]$CamelPattern) {
    foreach ($sub in (Split-CommandLine $Command)) {
        $argv = Split-Arguments $sub
        if ($argv.Count -lt 2) { continue }
        if ((Get-ExecutableName $argv[0]) -ne 'printenv') { continue }
        foreach ($a in @($argv[1..($argv.Count - 1)])) {
            $a = [string]$a
            if ($a.StartsWith('-')) { continue }
            if (Test-SensitiveEnvName $a $NamePattern $CamelPattern) { return $a }
        }
    }
    return ''
}

# Skener uvozovek s POZICI: pro kazdy znak stav (0 mimo, 1 jednoduche, 2 dvojite), priznak
# "escapovany", cislo dvojiteho retezce; tokeny (bily znak mimo uvozovky) se zacatkem, koncem
# a hodnotou bez uvozovek; hranice roury. $null = tvar, ktery vycet nepokryva.
function Get-QuoteMap([string]$Text, [bool]$IsPs) {
    $n = $Text.Length
    $state = New-Object int[] $n
    $escaped = New-Object bool[] $n
    $seg = New-Object int[] $n
    $tokens = New-Object System.Collections.ArrayList
    $stages = New-Object System.Collections.ArrayList
    $cur = New-Object System.Collections.ArrayList
    $sq = if ($IsPs) { "'" + [char]0x2018 + [char]0x2019 + [char]0x201A + [char]0x201B } else { "'" }
    $dq = if ($IsPs) { '"' + [char]0x201C + [char]0x201D + [char]0x201E } else { '"' }
    $esc = if ($IsPs) { '`' } else { '\' }
    $st = 0
    $segId = 0
    $tokStart = -1
    $buf = New-Object System.Text.StringBuilder
    $i = 0
    while ($i -lt $n) {
        $c = [string]$Text[$i]
        if ($st -eq 0) {
            if ($c -eq ' ' -or $c -eq "`t") {
                if ($tokStart -ge 0) { [void]$cur.Add(@{ Start = $tokStart; End = $i; Value = $buf.ToString() }); [void]$buf.Clear(); $tokStart = -1 }
                $i++; continue
            }
            if ($c -eq '|') {
                if ($tokStart -ge 0) { [void]$cur.Add(@{ Start = $tokStart; End = $i; Value = $buf.ToString() }); [void]$buf.Clear(); $tokStart = -1 }
                if (($i + 1) -lt $n -and $Text[$i + 1] -eq '|') { return $null }
                [void]$stages.Add($cur); $cur = New-Object System.Collections.ArrayList
                $i++; continue
            }
            if ('(){}<'.Contains($c) -or $c -eq "`n" -or $c -eq "`r") { return $null }
            if (-not $IsPs -and $c -eq '`') { return $null }
            if ($tokStart -lt 0) { $tokStart = $i }
            if ($c -eq $esc) {
                if (($i + 1) -ge $n) { return $null }
                $escaped[$i + 1] = $true
                [void]$buf.Append($Text[$i + 1]); $i += 2; continue
            }
            if ($sq.Contains($c)) { $st = 1; $state[$i] = 1; $i++; continue }
            if ($dq.Contains($c)) { $st = 2; $segId++; $state[$i] = 2; $seg[$i] = $segId; $i++; continue }
            [void]$buf.Append($c); $i++; continue
        }
        if ($st -eq 1) {
            $state[$i] = 1
            if ($sq.Contains($c)) {
                if ($IsPs -and ($i + 1) -lt $n -and $sq.Contains([string]$Text[$i + 1])) {
                    $state[$i + 1] = 1; [void]$buf.Append("'"); $i += 2; continue
                }
                $st = 0; $i++; continue
            }
            [void]$buf.Append($c); $i++; continue
        }
        # st 2 - dvojite uvozovky
        $state[$i] = 2
        $seg[$i] = $segId
        if (-not $IsPs -and $c -eq '`') { return $null }
        if ($c -eq $esc -and ($i + 1) -lt $n) {
            $next = [string]$Text[$i + 1]
            if ($IsPs -or ('$`"\'.Contains($next))) {
                $state[$i + 1] = 2; $seg[$i + 1] = $segId; $escaped[$i + 1] = $true
                [void]$buf.Append($next); $i += 2; continue
            }
        }
        if ($dq.Contains($c)) {
            if ($IsPs -and ($i + 1) -lt $n -and $dq.Contains([string]$Text[$i + 1])) {
                $state[$i + 1] = 2; $seg[$i + 1] = $segId; [void]$buf.Append('"'); $i += 2; continue
            }
            $st = 0; $i++; continue
        }
        [void]$buf.Append($c); $i++
    }
    if ($st -ne 0) { return $null }
    if ($tokStart -ge 0) { [void]$cur.Add(@{ Start = $tokStart; End = $n; Value = $buf.ToString() }) }
    [void]$stages.Add($cur)
    return @{ State = $state; Escaped = $escaped; Seg = $seg; Stages = $stages }
}

# Index tokenu, ktere jsou VZOREM grep/rg/git grep (od $From). $null = nepovoleny prepinac.
function Get-GrepPatternToken($Tokens, [int]$From, [string]$Flavor) {
    $letters = switch ($Flavor) { 'rg' { 'nilcwFvoHS' } default { 'nirlcwFEvohH' } }
    $patterns = New-Object System.Collections.ArrayList
    $positional = New-Object System.Collections.ArrayList
    $endOpts = $false
    $n = $Tokens.Count
    for ($i = $From; $i -lt $n; $i++) {
        $t = [string]$Tokens[$i].Value
        if (-not $endOpts -and $t -ceq '--') { $endOpts = $true; continue }
        if (-not $endOpts -and $t.StartsWith('--')) {
            $ok = switch ($Flavor) {
                'grep'   { ($t -ceq '--color') -or ($t -cmatch '^--(color|include|exclude)=.+$') }
                'rg'     { ($t -ceq '--no-config') -or ($t -cmatch '^--color=.+$') }
                default  { ($t -ceq '--color') -or ($t -cmatch '^--color=.+$') }
            }
            if (-not $ok) { return $null }
            continue
        }
        if (-not $endOpts -and $t.StartsWith('-') -and $t.Length -gt 1) {
            if ($t -cmatch '^-[ABC][0-9]+$') { continue }
            if ($t -cmatch '^-[ABC]$') {
                if (($i + 1) -ge $n -or ([string]$Tokens[$i + 1].Value) -notmatch '^[0-9]+$') { return $null }
                $i++; continue
            }
            $body = $t.Substring(1)
            $takesPattern = $false
            if ($body.EndsWith('e')) { $takesPattern = $true; $body = $body.Substring(0, $body.Length - 1) }
            foreach ($ch in $body.ToCharArray()) { if (-not $letters.Contains([string]$ch)) { return $null } }
            if ($takesPattern) {
                if (($i + 1) -ge $n) { return $null }
                [void]$patterns.Add($i + 1); $i++
            }
            continue
        }
        [void]$positional.Add($i)
    }
    if ($patterns.Count -eq 0) {
        if ($positional.Count -eq 0) { return $null }
        [void]$patterns.Add($positional[0])
    }
    return ,@($patterns)
}

function Get-SelectStringPatternToken($Tokens, [int]$From) {
    $valueParams = @('-pattern', '-path', '-literalpath', '-context')
    $switchParams = @('-simplematch', '-casesensitive', '-list', '-notmatch')
    $patterns = New-Object System.Collections.ArrayList
    $positional = New-Object System.Collections.ArrayList
    $n = $Tokens.Count
    for ($i = $From; $i -lt $n; $i++) {
        $t = ([string]$Tokens[$i].Value).ToLowerInvariant()
        if ($t.StartsWith('-') -and $t.Length -gt 1) {
            if ($switchParams -contains $t) { continue }
            if ($valueParams -contains $t) {
                if (($i + 1) -ge $n) { return $null }
                if ($t -eq '-pattern') { [void]$patterns.Add($i + 1) }
                $i++; continue
            }
            return $null
        }
        [void]$positional.Add($i)
    }
    if ($patterns.Count -eq 0) {
        if ($positional.Count -eq 0) { return $null }
        [void]$patterns.Add($positional[0])
    }
    return ,@($patterns)
}

# Programy, do kterych smi tect vystup vyhledavani: radky souboru jen preusporadaji nebo
# zkrati, nic z nich nespusti.
$script:EnvTextDownstream = @('head', 'tail', 'sort', 'uniq', 'wc', 'cut', 'select-object', 'sort-object', 'measure-object', 'out-null')

function Test-EnvOccurrenceText([string]$Command, $Occurrences, [string]$ToolName) {
    if (@(Split-Statement $Command).Count -ne 1) { return $false }
    $isPs = ($ToolName -eq 'PowerShell')
    $map = Get-QuoteMap $Command $isPs
    if ($null -eq $map) { return $false }
    $stages = $map.Stages
    if ($stages.Count -lt 1 -or $stages[0].Count -lt 2) { return $false }
    for ($s = 1; $s -lt $stages.Count; $s++) {
        if ($stages[$s].Count -lt 1) { return $false }
        $down = [string]$stages[$s][0].Value
        if ($down -notmatch '^[A-Za-z][A-Za-z\-]*$' -or $script:EnvTextDownstream -notcontains $down.ToLowerInvariant()) { return $false }
    }
    $tok = $stages[0]
    $head = [string]$tok[0].Value
    if ($head -notmatch '^[A-Za-z][A-Za-z\-]*$') { return $false }
    $exe = $head.ToLowerInvariant()
    $patternIdx = $null
    if (@('grep', 'egrep', 'fgrep') -contains $exe) { $patternIdx = Get-GrepPatternToken $tok 1 'grep' }
    elseif ($exe -eq 'rg') { $patternIdx = Get-GrepPatternToken $tok 1 'rg' }
    elseif ($exe -eq 'git') {
        $i = 1
        while ($i -lt $tok.Count) {
            $v = [string]$tok[$i].Value
            if ($v -ceq '-C') { $i += 2; continue }
            if ($v -ceq '--no-pager' -or $v -ceq '--no-optional-locks') { $i++; continue }
            break
        }
        if ($i -lt $tok.Count -and ([string]$tok[$i].Value) -ceq 'grep') { $patternIdx = Get-GrepPatternToken $tok ($i + 1) 'gitgrep' }
    }
    elseif ($isPs -and @('select-string', 'sls') -contains $exe) { $patternIdx = Get-SelectStringPatternToken $tok 1 }
    if ($null -eq $patternIdx) { return $false }

    foreach ($o in $Occurrences) {
        $hit = -1
        for ($k = 0; $k -lt $tok.Count; $k++) {
            if ($o.Start -ge $tok[$k].Start -and $o.End -le $tok[$k].End) { $hit = $k; break }
        }
        if ($hit -lt 0 -or $patternIdx -notcontains $hit) { return $false }
        $segs = New-Object System.Collections.Generic.HashSet[int]
        for ($c = $o.Start; $c -lt $o.End; $c++) {
            if ($map.State[$c] -eq 0) { return $false }
            if ($map.State[$c] -eq 2) { [void]$segs.Add($map.Seg[$c]) }
        }
        # Dvojite uvozovky: KAZDY `$` v celem retezci musi byt escapovany - `"${env:X}"`
        # nese `$` PRED vyskytem a `"\$X $Y"` jinou promennou vedle nej.
        foreach ($sid in $segs) {
            for ($c = 0; $c -lt $Command.Length; $c++) {
                if ($map.State[$c] -eq 2 -and $map.Seg[$c] -eq $sid -and $Command[$c] -eq '$' -and -not $map.Escaped[$c]) { return $false }
            }
        }
    }
    return $true
}

# Z117-Q27 = B (A117-N16): tela obalu, ktere spousti TEXT jinym shellem (`bash -c '...'`, `pwsh -Command ...`,
# `-EncodedCommand`, `cmd /c ...`) - i za `sudo` / `env` (`&` oddeli uz Split-CommandLine). Rozpoznani je TATAZ funkce jako v hooku gate
# (Get-WrapperTail + Get-ShellWrapperBody v _common.ps1), ne druha kopie.
function Get-WrapperBodies([string]$Text) {
    $out = New-Object System.Collections.ArrayList
    $subs = New-Object System.Collections.ArrayList
    foreach ($x in (Split-CommandLine $Text)) { [void]$subs.Add($x) }
    foreach ($x in (Get-GroupingSubcommand $Text 0)) { [void]$subs.Add($x) }
    foreach ($x in @($subs)) { foreach ($b in (Get-BraceSubcommand ([string]$x) 0)) { [void]$subs.Add($b) } }
    foreach ($sub in $subs) {
        $argv = Split-Arguments $sub
        if ($argv.Count -eq 0) { continue }
        $tail = Get-WrapperTail $argv
        if ($tail.Count -eq 0) { continue }
        $exe = (Get-ExecutableName (Remove-GroupingParen ([string]$tail[0]))).ToLowerInvariant()
        $rest = @(if ($tail.Count -gt 1) { $tail[1..($tail.Count - 1)] })
        $wb = Get-ShellWrapperBody $exe $rest
        if ($null -ne $wb) { [void]$out.Add($wb) }
    }
    return ,@($out)
}

# Telo obalu se rozhoduje JAKO PRIKAZ SAM (cteni, zapis do chranene cesty, jmenovani, promenne) - pravidly shellu,
# ktery ho spusti: nastroj a escape znak se na dobu rozboru prepnou a pak vrati (i pri vyjimce).
function Test-NestedSecretCommand([string]$Inner, [string]$ShellTool, $Config, [int]$Depth) {
    $prevTool = $script:ToolName
    $prevEsc = Get-ScannerEscape
    $prevCwd = $script:CwdUncertain
    # GSD TASK-207 (0.4.2, S042-N8): `cd` v tele obalu (`bash -c "cd ..."`) do vnejsiho prikazu nepatri - mnozina se obnovi.
    $prevCwdSet = @($script:CwdSet)
    try {
        if ($ShellTool -ne '') { $script:ToolName = $ShellTool; Set-ScannerEscape $ShellTool }
        return (Test-SecretCommand $Inner $Config $Depth)
    } finally {
        $script:ToolName = $prevTool
        Set-ScannerEscapeChar $prevEsc
        $script:CwdUncertain = $prevCwd
        $script:CwdSet = $prevCwdSet
    }
}

function Test-SecretCommand([string]$Command, $Config, [int]$Depth = 0) {
    $sec = Get-Field $Config 'secrets'
    $shapes = Get-Field $sec 'shapes'
    $worst = $null
    # GSD TASK-207 (0.4.2): doslovny `cd` se cte (Get-CwdReading); do 0.4.1 udelal kazdy `cd` cwd nejistym.
    $cwdRead = Get-CwdReading $Command
    # Telo obalu (`bash -c "..."`) se cte samo za sebe, jako do 0.4.1 - dedeni vnejsiho adresare je mez README 25
    # (/code-review kolo 1 CR-6, kandidat 0.4.3, AOPT-O43).
    $script:CwdUncertain = [bool]$cwdRead.Uncertain
    $script:CwdSet = @($cwdRead.Set)

    # Zapis je vlastnost KANDIDATA (bod 9 + N-H3, 0.2.0) - viz Get-PathCandidate. Telo
    # heredocu s datovym hostem se do rozboru cest nebere (bod 12); promenne prostredi se
    # hledaji nad CELYM textem - `echo $DB_PASSWORD` v tele `cat <<EOF` shell rozvine.
    $scan = Remove-DataHeredocBody $Command $Config
    # Polozka 7 (TASK-117): statementy, ktere soubor jen jmenuji, do rozboru cest nejdou.
    $split = Split-NamingStatement $scan $Command $script:ToolName
    foreach ($candidate in (Get-PathCandidate $split.Rest $Config)) {
        $r = Test-SecretPath $candidate.Value ([bool]$candidate.IsWrite) $Config ([bool]$candidate.AllowGlob)
        if ($null -eq $r) { continue }
        # GSD TASK-207 (0.4.2, S042-N2): jmeno domyslene sondou kopie / presunu - zprava rekne, ze jde o odhad. Verdikt i Id
        # (`selfProtect`) beze zmeny; jiny text nez u cesty z prikazu.
        # Kandidat je hashtable (Get-PathCandidate) i objekt (rozvinuta zastupna skupina) - pod StrictMode cist jen existujici klic.
        $isGuess = ($candidate -is [System.Collections.IDictionary] -and $candidate.Contains('Guess') -and [bool]$candidate['Guess'])
        if ($isGuess -and $r.Id -eq 'selfProtect') {
            $gs = [string](Get-Field $shapes 'selfProtectGuess' '')
            if ($gs -eq '') { $gs = [string](Get-Field $shapes 'selfProtect' '{path}') + ' (odhad)' }
            $r = $r.Clone()
            $r.Shape = $gs.Replace('{path}', [string]$candidate.Value)
        }
        if ($r.Decision -eq 'deny') { return $r }
        if ($null -eq $worst) { $worst = $r }
    }
    # H-b: jmenovani, ktere by v 0.2.0 rozhodlo, se zapise do auditu - bez cesty.
    if ($split.Named -ne '') {
        foreach ($candidate in (Get-PathCandidate $split.Named $Config)) {
            $r = Test-SecretPath $candidate.Value ([bool]$candidate.IsWrite) $Config ([bool]$candidate.AllowGlob)
            if ($null -ne $r) { Write-GateAudit $script:ToolName 'secrets:nameOnly' 'allow' $Config; break }
        }
    }

    if (Test-EnvironmentDump $Command) {
        # CR-Q6 (/code-review 0.3.1): politika `deny` (prepis smi zprisnit) prebije drivejsi audit.
        $ev = New-PolicyVerdict $sec 'envDump' ([string](Get-Field $shapes 'envDump' 'env'))
        if ($ev.Decision -eq 'deny') { return $ev }
        if ($null -eq $worst) { $worst = $ev }
    }

    $namePattern = [string](Get-Field $sec 'envVarNamePattern' '(^|_)(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)S?(_|$)')
    $camelPattern = [string](Get-Field $sec 'envVarNameCamelPattern' '')
    $name = Get-PrintenvSensitiveName $Command $namePattern $camelPattern
    if ($name -eq '') {
        $occ = Get-SensitiveEnvOccurrence $Command $namePattern $camelPattern
        if ($occ.Count -gt 0) {
            # H-g: rozhodnuti PER VYSKYT (M22) - mlci se, jen kdyz je textem kazdy z nich.
            if (Test-EnvOccurrenceText $Command $occ $script:ToolName) {
                Write-GateAudit $script:ToolName 'secrets:nameOnly:envVarText' 'allow' $Config
            } else {
                $name = [string]$occ[0].Name
            }
        }
    }
    if ($name -ne '') {
        $vv = New-PolicyVerdict $sec 'envVarRead' (([string](Get-Field $shapes 'envVarRead' '{name}')).Replace('{name}', [string]($name)))
        if ($vv.Decision -eq 'deny') { return $vv }
        if ($null -eq $worst) { $worst = $vv }
    }

    # Z117-Q27 = B (A117-N16): telo obalu (`bash -c 'cat .env'`, `pwsh -c "Get-Content .env"`) - do 0.3.0 mlcelo,
    # protoze `cat .env` byl jeden token s mezerou. Zanoreni do ctyr urovni (`bash -c "pwsh -c '...'"`).
    if ($Depth -lt 4) {
        foreach ($wb in (Get-WrapperBodies $split.Rest)) {
            $inner = [string]$wb.Text
            if ($wb.Kind -eq 'encoded') {
                # `-EncodedCommand <base64>` = UTF-16LE text skriptu; kdyz se dekodovat neda (promenna, vadny base64),
                # obsah neni videt -> ask (fail-closed).
                $decoded = ConvertFrom-EncodedCommandText $inner
                if ($decoded -eq '') {
                    $wv = New-PolicyVerdict $sec 'wrapperEncoded' ([string](Get-Field $shapes 'wrapperEncoded' 'pwsh -EncodedCommand'))
                    if ($wv.Decision -eq 'deny') { return $wv }
                    if ($null -eq $worst) { $worst = $wv }
                    continue
                }
                $inner = $decoded
            }
            $r = Test-NestedSecretCommand $inner ([string]$wb.ShellTool) $Config ($Depth + 1)
            if ($null -eq $r) { continue }
            if ($r.Decision -eq 'deny') { return $r }
            if ($null -eq $worst) { $worst = $r }
        }
    }

    return $worst
}

# ------------------------------------------------------------------ beh ---

$raw = Read-HookStdin
if ([string]::IsNullOrWhiteSpace($raw)) { Write-HookStderr $script:InternalMessage; exit 2 }

$payload = $null
try { $payload = $raw | ConvertFrom-Json } catch { $payload = $null }
if ($null -eq $payload) { Write-HookStderr $script:InternalMessage; exit 2 }

$toolName = [string](Get-Field $payload 'tool_name' '')
$toolInput = Get-Field $payload 'tool_input'
$script:Cwd = [string](Get-Field $payload 'cwd' (Get-Location).Path)
$mode = [string](Get-Field $payload 'permission_mode' 'default')
$script:PermissionMode = $mode
$script:ToolName = $toolName

$projectDir = $env:CLAUDE_PROJECT_DIR
if ([string]::IsNullOrWhiteSpace($projectDir)) { $projectDir = $script:Cwd }

$config = Get-HookConfig $PluginRoot $projectDir
$script:InternalMessage = Get-Text $config 'secretsInternalError' $script:InternalMessage

$known = @($script:ReadTools + $script:WriteTools + $script:CmdTools)
if ($known -notcontains $toolName) { Write-HookStderr $script:InternalMessage; exit 2 }

if (-not (Test-HookEnabled $config 'secrets')) { exit 0 }
# H-c: odmitnuty klic prepisu je videt v auditu jednou za session (CR-P10) a v kanarku (jen jmeno klice).
Write-OverrideRejectedAudit $toolName $config ([string](Get-Field $payload 'session_id' ''))

# Tyz skener jako brana, takze i tyz escape znak podle shellu (nalez Amber G1).
# Pro nastroje nad souborem (Read/Edit/Write) je hodnota bez vyznamu - skener se
# nepouzije - ale nastavit ji je levnejsi nez vetvit.
Set-ScannerEscape $toolName

$decision = $null
if ($script:CmdTools -contains $toolName) {
    $command = [string](Get-Field $toolInput 'command' '')
    if ([string]::IsNullOrWhiteSpace($command)) { Write-HookStderr $script:InternalMessage; exit 2 }
    $decision = Test-SecretCommand $command $config
    # CR-U (TASK-179, kola 5 a 6): prikaz s `#` jeste jednou BEZ komentare (cteni 0.3.0) - kde `#` komentarem neni, muze
    # cteni s komentarem videt mene. Z druheho cteni plati jen `deny` (audit ztlumen).
    # CR-W8 (kolo 7): spolecny protokol s gate.ps1 (_common.ps1, Invoke-PlainCommentReading).
    if (($null -eq $decision -or $decision.Decision -ne 'deny') -and (Test-NeedsPlainReading $command)) {
        $pr = Invoke-PlainCommentReading { Test-SecretCommand $command $config }
        if ($null -ne $pr -and $pr.Decision -eq 'deny') { $decision = $pr }
    }
} else {
    $path = [string](Get-Field $toolInput 'file_path' '')
    if ($path -eq '') { $path = [string](Get-Field $toolInput 'notebook_path' '') }
    if ($path -eq '') { $path = [string](Get-Field $toolInput 'path' '') }
    if ([string]::IsNullOrWhiteSpace($path)) { Write-HookStderr $script:InternalMessage; exit 2 }
    $decision = Test-SecretPath $path ($script:WriteTools -contains $toolName) $config
}

if ($null -eq $decision) { exit 0 }

# ZOPT-Q102 (0.3.1): seda zona (`audit`) = hook mlci a zapise radek auditu s ID tvaru; `ask` uz neexistuje.
if ($decision.Decision -eq 'audit') {
    Write-GateAudit $toolName ('secrets:' + [string]$decision.Id) 'allow' $config
    exit 0
}

# H-b (TASK-117): kazde `deny` jde do auditu s ID tvaru - nikdy s cestou ani jmenem.
Write-GateAudit $toolName ('secrets:' + [string]$decision.Id) 'deny' $config
$reason = ([string](Get-Text $config 'gateReason' 'Brana par. 6: {shape}')).Replace('{shape}', [string]$decision.Shape)
Write-DenyDecision $reason
