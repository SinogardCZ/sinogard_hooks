# sinogard-hooks

Zábradlí pro Claude Code sessions: **destruktivní git a DB operace, soubory se secrets,
cena obnovení session a upozornění, když se čeká na člověka.** Windows-first, PowerShell,
bez externích závislostí.

Plugin vznikl proto, že schvalovací brána („nic destruktivního bez výslovného souhlasu")
byla do té doby vynucená jen chováním modelu. Hook ji posouvá do harness vrstvy, kterou
si **model nemůže rozmyslet** — rozhodnutí padá mimo něj.

To ale neznamená, že selhat nemůže **vůbec**. Může, a stojí za to vědět jak: hook, který
překročí `timeout`, Claude Code **nezablokuje** — příkaz projde. Rozklad příkazové řádky
je navíc tokenizér, ne shell, takže **hook čte text příkazu, ne to, co z něj shell vyrobí.**
Úplný seznam hranic je v [Známá omezení](#známá-omezení).

---

## Co plugin dělá

| Hook | Událost | Co dělá |
|---|---|---|
| `gate.ps1` | `PreToolUse` nad `Bash`/`PowerShell` | Destruktivní git (force push na chráněnou větev, `reset --hard`, vynucené a vzdálené mazání větví, `clean -f`, přepis historie), rekurzivní mazání mimo povolené složky (včetně `[IO.Directory]::Delete` a `[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory`) a destruktivní DB operace → **deny**; od 0.4.0 i příkaz na cizím stroji (`ssh host "…"`). Od 0.4.1 mlčí nevynucené smazání lokální větve (`git branch -d <větev>`, audit `gitBranchDeleteMerged`; omezení 29). Šedá zóna → **audit** nebo **deny** podle politiky (od 0.4.0 žádné `ask`, viz níže). |
| `secrets.ps1` | `PreToolUse` nad `Read`/`Edit`/`Write`/`MultiEdit`/`NotebookEdit`/`Bash`/`PowerShell` | Čtení, zápis i výpis souborů se secrets, zástupný znak mířící na ně (`cat ~/.ssh/*`, `cat *.env`; od 0.4.0) a zápis do souborů, kterými se brána vypíná → **deny**. Výpis prostředí a čtení citlivé proměnné → **audit**. |
| `resume-cost.ps1` | `SessionStart` (`startup`/`resume`/`fork`) | Při startu **kanárek** („plugin běží, tyhle čtyři hooky jsou živé"). Při obnovení session hlásí cenu a zapisuje řádek do JSONL. Od 0.2.0 na každém startu hlásí **přírůstek řádků auditu** od minulého startu (výrok 6, TASK-106). Nic neblokuje. |
| `notify.ps1` | `Notification` | Upozorní, že se čeká na člověka. Nic neblokuje. |

### Dvě rozhodnutí — od 0.4.0 žádné `ask` (`ZOPT-Q102`)

- **deny** — nástroj se neprovede vůbec; důvod se vrátí modelu. Platí **i v režimu
  `bypassPermissions`** a s `--dangerously-skip-permissions`.
- **žádné rozhodnutí** — hook mlčí a platí normální tok oprávnění. Šedá zóna (**audit**)
  navíc zapíše řádek auditu s id tvaru.

Do 0.3.0 existovalo třetí rozhodnutí, **ask** (dotaz na oprávnění; v `bypassPermissions` se
vydával jako `deny`). Od 0.4.0 (rozhodnutí Toma `ZOPT-Q102` 2026-10-20, mapa Amber `A179-O3`, `A179-O17`, `A179-O18`;
vyvíjeno jako 0.3.1, číslo verze podle `A179-O19`) hook **na člověka nečeká nikdy**: každé bývalé `ask` má politiku
`audit` nebo `deny` (`gate.decisions`, `secrets.decisions`, `gate.opaque`, `gate.dbDestroyLocal`). Úplná mapa je
v [CHANGELOG 0.4.0](CHANGELOG.md). Tabulky níže jsou **historie** — `ask` v nich je verdikt
té verze. Strukturní test sady (`Assert-NoAskVerdict`) hlídá, že žádný běh hooku `ask`
nevydá a že zdroj ani výchozí konfigurace `ask` neznají.

### Třídy `ask` — a jak se měnily od 0.1.8 (historie do 0.3.0)

Rozsah brány je **rozhodnutí zadavatele**, ne technická nutnost. Po prvních ostrých
sessions se spočítalo, co se doopravdy ptalo, a nad těmi čísly padla rozhodnutí
Toma 2026-09-07/T36-F1 `T-10 A`, 2026-09-07/`T36-O5 A` a 2026-09-08/`T36-Q7 A`.
V 0.1.11 pak nálezy Ady N28, N34 a N35 ukázaly, že tři z těch tříd byly popsané
**jinak, než jak se chovaly**:

| třída | do 0.1.8 | od 0.1.9 | od 0.1.10 | od 0.1.11 | proč |
|---|---|---|---|---|---|
| `git rebase` | ask | **allow** | allow | allow | běžná práce s historií vlastní větve |
| `git clean -fdX` (jen ignorované) | ask | **allow** | allow | allow | úklid buildu; `-fdx` zůstává `deny` |
| SQL, které v příkazu **není vidět** (`-f`, `<`, `<<< $VAR`, `cat x.sql \| psql`) | ask | **allow + audit** | allow + audit | allow + audit | rozsah neznáme, ale je to běžná práce — místo dotazu se událost **zapíše** |
| 🔴 **viditelné destruktivní SQL vedle `-f` / `<`** (`psql -h prod -c "DROP TABLE x" < /dev/null`) | ask | allow + audit | allow + audit | **deny** | N28: marker „ze souboru" se vyhodnocoval **dřív** než pravidlo — obcházení `deny` → `allow` |
| 🔴 **`dropdb` vedle `-f` / `<`** (`dropdb -h prod mydb < /dev/null`) | ask | allow + audit | allow + audit | **deny** | A-1: táž třída o řádek níž — destruktivnost nese i **jméno programu**, nejen text SQL |
| **obal, ve kterém se obsah proměnné SPUSTÍ** (`bash -c "$x"`, `eval $cmd`, `cmd /c %X%`, `pwsh -c $x`, `Start-Process $x`, `. $x`, `iex $cmd`) | ask | ask | **audit** | **ask** | N34: rozlišovač v kódu dělil „PS operátor `&`" × zbytek, ne „spustí se" × „nespustí se" |
| **hodnota / výraz s proměnnou** (`"EXIT=$code"`, `$out \| Select-String`, `[Math]::Truncate($x)`, `$TOOL git push`) | ask | ask | **audit** | audit | slepé místo pluginu; rozhodne o něm normální tok oprávnění Claude Code |
| **nerozebratelný tvar s destruktivním literálem** (`Where-Object { … -or (git reset --hard) }`, `$_.Delete()`, `$SUDO git reset --hard`) | ask | ask | **audit** | **ask** | N35: hlavu rozebrat neumíme, ale literál v ní **vidět je** |
| neukončený heredoc, zanoření > 5 | ask | ask | **audit** | **ask** | N35: obě mají ve výpisu 46 dotazů **0 výskytů**, takže `ask` nestojí nic |
| kód interpretu s destruktivním voláním (`python -c "shutil.rmtree(…)"`) | ask | ask | **ask** | ask | jméno volání v těle vidět **je** |
| `python -c` bez destruktivního tokenu | ask | ask | **audit** | audit | kód nerozebereme, ale token v něm není |
| čtení `.claude/settings.local.json` | ask | ask | ask | ask | nese hodnoty secrets |
| `ssh host "příkaz"`, `ssh prod <<EOF` | ask | ask | ask | ask | cizí stroj, kde naše pravidla neplatí |
| krátká absolutní cesta `/xxx` | ask | ask | ask | ask | od přepínače `cmd` k nerozeznání |
| spuštění proměnné (`& $cmd`) | ask | ask | ask | ask | obsah se spustí, a ten nevidíme |
| `-EncodedCommand` a jeho zkratky | ask | ask | ask | ask | příkaz je zakódovaný, ne skrytý omylem |

**Cena 0.1.11 nad reálnými čísly: žádná.** Výpis 46 příkazů, na které se plugin ptal
7. 9., dává po všech třech opravách pořád **2 `ask`** a **0 `deny`** — sada to drží
jako fixturu (`tests/fixtures/ask-vypis-2026-09-07.json`), ne jako větu.

➕ **0.2.0 (TASK-106, 2026-09-13) — deset bodů nad měřením 157 událostí brány z 73
transkriptů (2026-09-06 → 09-12).** Výroky Amber 2026-09-12 v mandátu Toma; čísla jsou
z fáze 1 téhož úkolu (`docs/logs/session/2026-09-12-task-106-…-hlaseni-01` v GSD):

| třída | do 0.1.11 | od 0.2.0 | proč (změřeno) |
|---|---|---|---|
| **obal s LITERÁLNÍ hlavou a proměnnou v těle** (`pwsh -Command "git status; Write-Host $x"`, `bash -c "echo $HOME"`) | ask (`invoked`) | **rozebere se** — rozhodují listy uvnitř | 41 ze 44 dotazů `invoked` mělo tenhle tvar, pravých 0; `Test-Unexpandable` běžel nad celým vnitřkem obalu |
| obal s proměnnou nebo substitucí **v hlavě** (`bash -c "$x"`, `bash -c "$cmd arg"`, `pwsh -c "$x"`, `cmd /c %X%`, `eval $cmd`, `bash -c "$(cat cmd.txt)"`) | ask | ask | obsah se spustí — kontrolní skupina zúžení |
| **blok, kterým statement nekončí** (`if ($x) { rm -rf src } else { git status }`, `try { … } catch { … }`, `{ … } # pozn.`) | **allow** (nerozebráno) | podle těla: `deny`/`ask` | stará díra K2 (0.1.4); výrok 2: práh „bez vzorku se brána nemění" chrání před zúžením, ne před zavřením díry |
| glob, který na chráněné **JMÉNO** narazí **náhodou** (`head .github/workflows/*.yml` ~ `secrets.yml`, `ls docs/technical/*.json`) | ask | **audit** (`secrets:wildcardName`, hook mlčí) | 2 ze 3 dotazů `wildcardPath`; výroky 7 + 8 |
| glob, který na secret **míří vzorem** (`cat *.env`, `cat .env*`, `cat *secrets.json`) | ask | ask | 🔴 `C1` delta review Amber 2026-09-13: první tvar 0.2.0 ho poslal do auditu — regrese, `permissions.deny` kryje jen tool `Read`. Jméno globu sedne na `envFile.denyNames`, nebo glob bez zástupných znaků **vypisuje** chráněné jméno |
| glob, který **míří na chráněnou CESTU** (`cat ~/.aws/*`, `ls ~/.ssh/*`, `.docker/*.json`, `*.pem`) | ask | ask | `denyPathPatterns` sedne doslova na text globu nebo glob jmenuje adresář z `protectedPaths` |
| glob **bez přípony nebo se zástupným znakem uvnitř jména** (`cat *`, `Get-Content .en?`) | ask | **audit** | 🔴 **pojmenovaná mez:** dnešní kód nerozliší od `*.yml`; **druhá vrstva pro shellový tvar neexistuje** (`permissions.deny` kryje jen `Read`); Bash `*` tečkové soubory nerozvíjí, PowerShell ano; spouštěč = fixture adresář **nebo** textové kritérium „vzor vypisuje jméno, ne jen příponu" (omezení 9) |
| chráněné jméno **v textu**, ne v pozici cesty (`$_.Key`, `SelectOption.Key`, `console.log(obj.key)`, próza v `cat >> x <<EOF`) | **deny** (`secretFile`) | mlčí | N-H1: 3 ze 7 `deny` ve vzorku byly identifikátory s příponou `.Key`, 1 próza |
| čtení souboru brány s `2>/dev/null` / `2>&1` (`cat ~/.claude/settings.json 2>/dev/null`) | ask (`selfProtect`, „zápis") | mlčí | N-H3: `isWrite` byl jeden příznak na celý příkaz; od 0.2.0 je vlastnost kandidáta |
| `…KeyId` (`$env:Gsd__Cursor__ActiveKeyId`) | ask (`envVarRead`) | mlčí | N-H4: identifikátor klíče, ne secret — 4 z 5 dotazů `envVarRead` |
| krátká absolutní cesta `/xxx` (`rm -rf /srv`) | ask, hláška o rouře | ask, hláška o **krátké cestě** | bod 4: rozhodnutí se nemění, věta ano |

🔴 **Co se tím NEotevřelo:** destruktivní literál uvnitř obalu je `deny` dál
(`pwsh -Command "git reset --hard; Write-Host $x"`), přesné chráněné jméno v pozici cesty
je `deny` dál (`cat .github/workflows/secrets.yml`, `openssl -in server.key`), přesměrování
a `--file=` s chráněnou cestou jsou `deny` dál (N14), `cat *.env` / `cat .env*` / `cp *.pem x`
jsou `ask` dál (`C1`). Politika `gate.opaque` se **nezměnila**
(`invoked` = `ask`) — zúžení je v kódu, ne v konfiguraci.

🔴 **„audit" není totéž co „allow".** Hook **mlčí** — zapíše řádek do
`${CLAUDE_PLUGIN_DATA}/gate-audit.jsonl` (čas, nástroj, id tvaru, rozhodnutí —
**nikdy obsah příkazu**) a **nevydá rozhodnutí**. Kdyby vydal
`permissionDecision: allow`, přeskočil by tím vrstvu oprávnění Claude Code; ticho ji
nechá rozhodnout. Bez `CLAUDE_PLUGIN_DATA` se nezapisuje nic a hook mlčí dál:
evidence je fail-open a nesmí být důvod, proč brána spadne.

🔴 **Co se tím NEotevřelo:** SQL, které v příkazu **vidět je**, se rozhoduje dál podle
hostitele. `echo "DROP TABLE users" | psql -h prod` je pořád `deny`.

Politika je konfigurace (`gate.opaque`), hodnoty `audit | ask`; **cokoli jiného se čte
jako `ask`** — fail-closed.

🔴 **Audit má od 0.2.0 čtenáře** (výrok 6, TASK-106): 2026-09-12 měl soubor 1 197 řádků
a nikdo ho nikdy nečetl — log bez čtenáře je „allow s mezikrokem", ne doklad. Dva čtenáři:
① kanárek na `SessionStart` hlásí **přírůstek řádků od minulého startu** (značka
`audit-canary.json` vedle auditu); ② `tests/_audit-report.ps1` vypíše rozpad per tvar
a rozhodnutí (`-Since <ISO čas>` = přírůstek za session, `-Json` pro stroje) — volá ho krok
uzávěry v GSD. Nový tvar `secrets:wildcardName` zapisuje `secrets.ps1` (glob nad chráněným
jménem, viz omezení 9).

➕ **0.3.0 (TASK-117, 2026-10) — `secrets` jen u čtení obsahu, tři díry 0.2.0 zavřené,
přepis projektu smí bránu jen zpřísnit (výjimky `opaque` a `dbDestroyLocal`).** Rozhodnutí Toma `Z117-Q1`–`Q22`
(zadání a hlášení TASK-117 v GSD); měření fáze 1 a 2 v `docs/logs/mutants/task-117/` repa GSD.
Změna verdiktu má u sebe vždy tag rozhodnutí:

| tvar | do 0.2.0 | od 0.3.0 | proč |
|---|---|---|---|
| příkaz, který chráněný soubor **jen jmenuje** a jehož výstup **nikam neteče** (`git ls-files X`, `git check-ignore -v X`, `git ls-tree --name-only <tree> X`, `Test-Path X`, `ls`/`dir`/`Get-ChildItem X`, i `ls ~/.ssh/*`) | `deny` / `ask` | **mlčí** + audit `secrets:nameOnly` (bez cesty) | `Z117-Q1/Q2/Q3/Q5`: obsah souboru nikdo nečte. Jen **uzavřený výčet** s povolenými přepínači per program (`git ls-tree` bez `--name-only` vypíše id blobu → `deny` dál); roura, substituce, proměnná, seskupení, blok nebo přesměrování (kromě stderr do nicoty) = jako 0.2.0. Neplatí v příkazu, který definuje funkci nebo alias, mění `PATH`, načítá cizí kód (`source`, `.`, `Import-Module`), spouští text (`eval`, `iex`) nebo nese heredoc (nález councilu: zastínění `ls() { cat "$@"; }`) |
| 🔴 **seskupení v PowerShellu** `Get-Content (Get-ChildItem .env)`, `cat (ls .env)`, `-Body (Get-Content -Raw .env)` | **mlčí** | `deny` (podle třídy souboru) | `Z117-Q16`, nález N-C: token nesl závorku (`.env)`) a žádný vzor ho nechránil. Obsah `( … )` / `@( … )` se rozebírá jako podpříkaz |
| 🔴 **`@soubor`** `curl -d @.env`, `--data-binary @.env`, `-F f=@.env` | **mlčí** | `deny` | `Z117-Q16`, nález N-D (council, Codex): odeslání souboru se secrets na síť bez dotazu |
| nástroje na klíče `openssl`, `ssh-keygen`, `keytool`, `certutil`, `gpg` s holým jménem souboru (`openssl rsa -in private.pem`) | mlčí | `deny` | `Z117-Q6`: `secrets.pathCommands` (omezení 22) |
| `printenv API_KEY`, `Get-Content Env:\API_KEY`, `gc Env:/API_KEY`, `(Get-Item Env:\API_KEY).Value` | mlčí | `ask` (`envVarRead`) | `Z117-Q15`, `A117-O5`: hodnota jedné proměnné; `awk ENVIRON`, `python os.environ`, `declare -p` zůstávají mezí (omezení 23) |
| jméno citlivé proměnné **jen jako text** ve vzoru `grep`/`rg`/`git grep`/`Select-String` (`grep -n "^\$env:GSD_E2E_PASSWORD" f` v Bashi, `Select-String -Pattern '$env:X'`) | `ask` | **mlčí** + audit `secrets:nameOnly:envVarText` | `Z117-Q14/Q22`: uzavřený výčet (omezení 23); týž příkaz v PowerShell nástroji je `ask` (`\` tam není escape) |
| `$x = 'git'; & $x reset --hard` | `ask` (pod zúžením projektu ticho) | `deny` | `Z117-Q17`, nález N-B: hlava po literálním přiřazení se rozbalí |
| `$m = "C:\…\mutant.ps1"; & $m -Id x` | `ask` (`invoked`) | **mlčí** | `Z117-Q17`: rozbalená hlava = literální volání skriptu (omezení 1) |
| 🔴 DB **`Addr=` / `Address=` / `Network Address=`** vzdálený (`dotnet ef database update --connection "Addr=db.firma.cz;…"`) | **mlčí** | `deny` | `Z117-Q16`, `T117-N13`: synonyma SqlClient; všechny hodnoty všech synonym, rozhoduje nejpřísnější |
| DB vzdálený hostitel **v uvozovkách / slepený / v URI bez uživatele** (`sqlcmd -S "db.firma.cz"`, `-Sdb.firma.cz`, `psql postgresql://db.firma.cz/x`), návnada `Server=localhost;Addr=db.firma.cz` | `ask` | `deny` | `Z117-Q16` |
| LocalDB `(localdb)\MSSQLLocalDB` v `--connection` | `deny` (vzdálená) | `ask` (místní) | `Z117-Q18`: LocalDB je místní instance pod uživatelem — pevná množina v kódu |
| `sqllocaldb delete <instance>` (smaže instanci **i všechny její DB**) | mlčí | `ask` | `Z117-Q20`, nález Amber A117-N4; `sqllocaldb stop` beze změny |
| lokální destruktivní DB operace s projektovým `gate.dbDestroyLocal` | `ask` | `ask` / `deny` / **mlčí + audit** podle přepisu | `Z117-Q13/Q19` (H-f, „Konfigurace") |
| projektový přepis, který bránu **uvolňuje** (`{"gate":{"denyPatterns":[]}}`, `localDbHosts` se vzdáleným hostitelem, `opaque.encoded: audit`, neznámý klíč) | platil | **odmítnut** (platí výchozí hodnota), kanárek + audit `config:overrideRejected` | `Z117-Q21` (H-c, „Konfigurace") |
| zápis do `hooks/hooks.json` a `hooks/config/*` **mimo nainstalovanou kopii pluginu** (vývojový klon) | `ask` (`selfProtect`) | **mlčí** | `Z117-Q23` (a): chráněné jen pod `.claude/plugins/`; cesta se posuzuje absolutní (relativně k `cwd`, `..` sbalené); `.claude/settings*.json` a `.claude/sinogard-hooks.json` chráněné všude |
| výpis prostředí, který teče jen do filtru podle **jména** a končí projekcí na jméno nebo počtem (`Get-ChildItem Env: \| Where-Object Name -like 'GSD_TEST*' \| Select-Object -ExpandProperty Name`, `gci env: \| % Name`) | `ask` (`envDump`) | **mlčí** | `Z117-Q23` (c); filtr podle hodnoty, skript-blok, projekce `Value` nebo výpis bez projekce = `ask` dál |
| 🔴 **cíl kopie / přesunu** do chráněné cesty (`cp x .claude/settings.json`, `Copy-Item … -Destination …`, `mv` do nainstalované kopie, `xcopy`, `robocopy`) | **mlčí** | `ask` / `deny` | `Z117-Q25`; omezení 25 |
| 🔴 Bash skupina `{ cat .env; }` (i do roury, ve funkci, se zápisem), prefix `\\?\` / `\\.\` u nástrojů nad souborem, `curl --data-urlencode name@soubor` / `--variable`, `InvokeScript(…)` / `[scriptblock]::Create(…)` | **mlčí** (`\\?\…\.env` jen `ask`) | `deny` / `ask` jako bez obalu | `Z117-Q26` (`A117-N5`–`N8`) |

🔴 **Audit nese od 0.3.0 i `ask` a `deny`** (`Z117-Q8`, H-b): řádek má id tvaru
(`gate:git-reset-hard`, `gate:opaque:invoked`, `secrets:secretFile`, `secrets:envVarRead`) a vydané
rozhodnutí; `ask` vydaný v bypassu jako `deny` nese `ask-bypass`. **Text příkazu, cesta ani jméno
proměnné do auditu nejdou** — test to tvrdí u každého nového tvaru.

---

## Instalace

```jsonc
// .claude/settings.json vašeho projektu
{
  "extraKnownMarketplaces": {
    "sinogard-hooks": {
      "source": { "source": "github", "repo": "SinogardCZ/sinogard_hooks" }
    }
  },
  "enabledPlugins": {
    "sinogard-hooks@sinogard-hooks": true
  }
}
```

Ověření, že plugin běží: spusťte `/hooks` — čtyři události se zdrojem `Plugin Hooks`.
Druhý doklad přijde sám: **při startu session se objeví kanárek** se stavem všech
čtyř hooků. Když kanárek chybí, brána neběží.

---

## Konfigurace

Výchozí hodnoty jsou v [`hooks/config/defaults.json`](hooks/config/defaults.json).
Projekt je může přepsat souborem `.claude/sinogard-hooks.json` ve své složce:

```jsonc
{
  "hooks": { "gate": true, "secrets": true, "resumeCost": true, "notify": false },
  "notify": { "channel": "osc9" }
}
```

### Slučování je JEDNOÚROVŇOVÉ (od 0.1.11)

**Pravidlo je jedno a platí pro každý klíč nejvyšší úrovně stejně** — `gate`, `secrets`,
`notify`, `hooks`, `resumeCost`:

- je-li hodnota na obou stranách **objekt**, sloučí se **o jednu úroveň** (klíč po klíči),
- **pole a skaláry se nahrazují CELÉ**.

Takže `{"gate":{"opaque":{"variable":"deny"}}}` přepíše `gate.opaque` a **nechá být**
`denyPatterns`, `allowedRemoveRoots` i `shapes`; `{"gate":{"denyPatterns":[]}}` by naopak
ten seznam vyprázdnil celý — **od 0.3.0 ho ale odmítne kontrola obsahu (níže)**. Důvod
původního mělkého slučování tím drží — položku seznamu pořád nejde jen odebrat — jen kvůli
jednomu klíči už nemizí zbytek objektu. Hlouběji než o jednu úroveň se **vědomě nejde**.

### Přepis smí bránu jen ZPŘÍSNIT (od 0.3.0, H-c; od 0.4.0 bez výjimek)

ℹ️ **Od 0.4.0 výjimky `opaque` a `dbDestroyLocal` neplatí** (review Amber A6): `gate.opaque` je pravidlo `policy`
(jen `audit` → `deny`) a `gate.dbDestroyLocal.databases` smí výchozí vzory jen **zúžit** (`subset`). Projekt proto
nemůže povolit vlastní jména — přepis `Hrms*` (žádost HRMS, `Z117-Q13`/`Q19`) se odmítne. Do 0.3.0 tu stálo
*„s pojmenovanými výjimkami `opaque` a `dbDestroyLocal`"*.

Do 0.2.0 se obsah přepisu nekontroloval: `{"gate":{"denyPatterns":[]}}` vypnulo
`git reset --hard` a `localDbHosts` s `db.firma.cz` udělalo ze vzdáleného serveru „lokální".
Od 0.3.0 (`Z117-Q21`, Tom 2026-10-08) platí pravidla z `_overridePolicy` ve **výchozí**
konfiguraci — čtou se před sloučením, takže je přepis sám změnit nemůže:

| klíč přepisu | přijat, když |
|---|---|
| seznamy, jejichž přidání zpřísňuje (`gate.denyPatterns`, `auditPatterns`, `rawDestructiveTokens`, `interpreterDestructiveTokens`, `interpreterDbTokens`, `sqlClients`, `shellInterpreters`, `codeInterpreters`, `remoteShells`, `protectedBranches`; `secrets.denyPathPatterns`, `auditPathPatterns`, `selfProtectPathPatterns`, `protectedBaseNames`, `protectedPaths`, `pathCommands`, `writeCommands`) | obsahuje **všechny** výchozí položky |
| seznamy, jejichž přidání povoluje (`gate.allowedRemoveRoots`, `secrets.dataHeredocHosts`) | jen **vybírá** z výchozích |
| `gate.localDbHosts` | jen jména z pevné místní množiny v kódu: `localhost`, `127.0.0.1`, `::1`, `(local)`, `.`, `(localdb)\<instance>` |
| `gate.opaque`, `gate.decisions`, `secrets.decisions` (od 0.4.0, pravidlo `policy`) | hodnoty `audit` / `deny`; klíč s výchozím `deny` zůstává `deny`; neznámý klíč se odmítne |
| `secrets.envFile` | `denyNames` nadmnožina, `allowNames` podmnožina, `otherPolicy` beze změny |
| `gate.dbDestroyLocal` | schéma níže |
| `hooks`, `texts`, `notify`, `resumeCost`, klíče začínající `_` | beze změny |
| cokoli jiného (`shapes`, `auditFile`, regexy jmen proměnných, neznámý klíč) | **odmítnuto** |

**Režim selhání: odmítne se jen vadný klíč** — platí jeho výchozí hodnota, zbytek přepisu
platí dál. Zahodit celý přepis by tiše zrušilo i jeho zpřísnění; zakázat vše by zamklo
i session, která má přepis opravit. Odmítnutí je vidět: kanárek vypíše
`· přepis: odmítnuto N klíčů (gate.denyPatterns, …)` a každé volání brány, které odmítnutý
klíč potkalo, zapíše audit `config:overrideRejected:<klíč>` (jen jméno, nikdy hodnota).

### Lokální destruktivní operace nad DB per projekt (`gate.dbDestroyLocal`, od 0.3.0, H-f; od 0.4.0 `ZOPT-Q102`)

```jsonc
{ "gate": { "dbDestroyLocal": { "decision": "allow", "databases": ["*_test_*"] } } }
```

**Od 0.4.0** (`ZOPT-Q102`, `A179-O3` Q10): výchozí `{"decision":"allow","databases":["*_test_*","*_test","*_dev"]}`.
⚠️ **HRMS (`A179-O6`):** lokální databáze HRMS (`Hrms`, `Hrms…Test`, `Hrms…Migration`; změřeno 2026-10-21, 31 z 31) na
výchozí vzory **nesedí** a přepisem je povolit nejde — agentem psané `DROP DATABASE` / `ef database drop` / `sqllocaldb
delete` je v HRMS vždy `deny` (do 0.3.0 `ask` nebo `deny`). Testy (`dotnet test`) a skripty hook nevidí, ty se nemění.
Destruktivní operace na **místním** hostiteli nad databází, jejíž jméno příkaz **nese** a které sedí na vzor → hook mlčí
a zapíše audit `gate:dbDestroyLocal`; cokoli jiného → `deny`. Jména se čtou doslova z příkazu: `-d`/`--dbname`,
`dbname=`, URI, `Database=`/`Initial Catalog=`, `PGDATABASE=`, první poziční argument `psql`, cíl `dropdb`, jméno
v `DROP DATABASE` (u `DROP DATABASE`/`dropdb`/`ef database drop` rozhoduje **rušená** databáze, ne údržbová, ke které se
klient připojí). Každé nalezené jméno musí sedět. Nečitelné (`deny`): žádné jméno, proměnná, `USE`, meta-příkaz psql,
dynamické SQL (`EXEC`, `EXECUTE`, `sp_executesql`, `dblink`), SQL s komentářem (`/**/`, `--`), trojdílné jméno objektu
(i `[a].[my schema].[c]`; vedlejší účinek: tečky v textu SQL jako `'A. B. C'`), seznam jmen v `DROP DATABASE a, b`, příkaz
`sqlcmd` (`:connect`, `:r`, `!!` …), SQL ze souboru nebo stdin vedle viditelného (`-f`, `--file`, `-fx`, `-i`, `-ix`,
`--input-file`, `<`; u `dropdb` jsou `-f`/`-i` volby `--force`/`--interactive`), zkratka dlouhé volby psql/dropdb
(`--fil=`, `--ho=`), escape `]]` / `""` ve jménu, pgcli s DSN, `sqllocaldb delete`, tvar uvnitř kontejneru (`AOPT-O26`).
**`allow` jen pro JEDNODUCHÝ příkaz (CR-U, TASK-179):** jediný statement, jehož všechny listy jsou tentýž SQL klient
(nebo tělo heredocu pro něj) — žádný další příkaz (`cd x; …`, `dropdb x && createdb x`, `$env:PGPASSWORD = …; …`),
roura (`| cat`, i SQL rourou `echo … | psql`), komentář, substituce ani výraz kolem příkazu (`X + (psql …)`); v textu
příkazu žádné jméno `PGHOST`, `PGHOSTADDR`, `PGSERVICE`, `PGSERVICEFILE`, `PGSYSCONFDIR`, `SQLCMDSERVER`, `PSQLRC`
(ani se escapem `PGHO\ST`) a v prostředí hooku jsou všechny prázdné. `2>&1`, `&>/dev/null` (Bash) a prefix
`PGPASSWORD=x psql …` (Bash) jednoduchost neruší. Cokoli jiného → `deny`; se jménem ve vzoru jako tvar
`gate:dbDestroyLocalCompound`, jehož hláška jmenuje povolený tvar (`psql -d <db> -c "…"` / `dropdb <db>`; `A179-O7`);
s proměnnou hostitele v prostředí hooku jako `gate:dbDestroyLocalEnv` (hláška jmenuje proměnnou). Statement musí
**začínat** tím SQL klientem: obal (`sudo`, `env`, `bash -c`, `pwsh -c`, `cmd /c`) načítá startovní soubory, které
`PGHOST` nastavit mohou, a před klientem smí stát jen přiřazení `PGPASSWORD`, `PGUSER`, `PGDATABASE`, `PGPORT`,
`PGCONNECT_TIMEOUT`, `PGAPPNAME` (Bash) nebo obalová závorka PowerShellu (`(psql …)`).
**Mez:** proměnnou nastavenou profilem shellu (`~/.bashrc`), který načte jen nástroj Bash a ne proces hooku, ani
existující `~/.psqlrc` s `\c` na jiný server hook nevidí — „bez hostitele = místní" pak neplatí; kdo má v profilu `PGHOST` na vzdálený server nebo `~/.psqlrc` s `\c`, ať v projektu nastaví
`gate.dbDestroyLocal` na `deny`. Přepis smí `databases` jen **zúžit** (s `decision: deny` se vzory nečtou); `decision`
`allow` | `deny`; `hosts` se nečte.

ℹ️ **Do 0.3.0** platilo: výchozí `{"decision":"ask","databases":[],"hosts":[]}` = chování 0.2.0. `deny` → lokální
destruktivní operace `deny`. **`allow` = hook MLČÍ a zapíše audit `gate:dbDestroyLocal`**
(bez jména DB, serveru i textu příkazu) — ne `permissionDecision: allow`; v headless běhu
(`claude -p`) proto projekt potřebuje i vlastní pravidlo `permissions.allow`. `allow` platí
**jen** pro příkaz, který jméno serveru i databáze nese sám (`Z117-Q19`; konfigurace projektu
se nečte — může nést tajemství a mezi kontrolou a během se změnit):

- `sqlcmd -S <server> -Q "[ALTER DATABASE [X] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;] DROP DATABASE [X]"`
  — přepínače jen `-S`, `-Q`, `-E`, `-b`; jedno jméno; `EXEC`, dynamické SQL, `GO`, `USE`,
  komentáře, druhý příkaz → `ask`;
- `dotnet ef database drop --connection "Server=…;Database=…"` (EF Core 11+; na EF Core 10
  `--connection` u `drop` neexistuje).

Server: **právě jedna** hodnota ze synonym (`Server`, `Data Source`, `Address`, `Addr`,
`Network Address`), v `hosts` **a** v pevné místní množině v kódu. Databáze: právě jedna
hodnota (`Database` / `Initial Catalog`), vzor z `databases` (glob `*`/`?`) ukotvený na celé
jméno bez ohledu na velikost písmen (`Hrms*` ≠ `ProdHrms`). Dvě hodnoty, proměnná, roura,
přesměrování, prefix proměnné prostředí, argument za `--`, příkaz bez jména (`dotnet ef
database drop` bez `--connection`), `dropdb`, `psql -c "DROP DATABASE …"` → `ask`. Vzdálený
hostitel = `deny` vždy; `sqllocaldb delete` (smaže instanci i s DB) se `allow` netýká nikdy.

<details>
<summary>🔴 Do 0.1.10 to tak nebylo — a bylo to past (nález K2-1 review Amber)</summary>

Slučování bylo mělké na nejvyšší úrovni, takže override s jednou hodnotou z `gate`
**zahodil všechno ostatní** a ty klíče padly na vestavěné fallbacky.
Změřeno (0.1.10) s override `{"gate":{"opaque":{"variable":"audit"}}}`:

| příkaz | bez override | s tímhle override |
|---|---|---|
| `git reset --hard` | `deny` | **žádné rozhodnutí** |
| `git branch -D feature/x` | `deny` | **žádné rozhodnutí** |
| `git filter-branch …` | `deny` | **žádné rozhodnutí** |
| `rm -rf bin` (povolená složka) | žádné rozhodnutí | **`deny`** |
| `rm -rf src`, `psql -h prod -c "DROP TABLE x"` | `deny` | `deny` |

Šlo to **oběma směry**: brána ztratila tvary, které měla držet, a zároveň začala
blokovat běžnou práci, protože `allowedRemoveRoots` zmizely s ní. Pravidla, která žijí
v kódu (rekurzivní mazání, DB podle hostitele), držela dál — proto se ta ztráta
nepoznala podle toho, že by „přestalo fungovat všechno".
ℹ️ Od 0.3.0 je u DB nastavitelné jen rozhodnutí o **lokální** destruktivní operaci
(`gate.dbDestroyLocal`); „vzdálený = `deny`" zůstává v kódu a „místní" určuje pevná množina
v kódu, ne přepisovatelné `localDbHosts`.

Táž stavba je u `secrets` (nález Ada N43): `{"secrets":{"envFile":{…}}}` by zahodilo
`denyPathPatterns`, tedy `id_rsa`, `.envrc` i `secrets.json`. Právě proto je oprava
generická pro každý top-level objekt, ne vyjmenovaná pro `gate`.

Sada nesla tenhle stav jako **doklad omezení**; od 0.1.11 nese tytéž příkazy jako
**doklad opravy** (sekce `K2-1` v `tests/gate.tests.ps1`, `N43` v `tests/secrets.tests.ps1`).
ℹ️ Věta *„tvar hlubšího slučování je rozhodnutí do v0.2"* platila do 0.1.10;
rozhodlo se v **0.1.11** (TASK-106 bod 10, nález Ada N42).

</details>

`userConfig` pluginu se vědomě nepoužívá: ukládá se do globálních user settings, tedy
společně pro všechny projekty na stroji. Zábradlí musí jít nastavit **per projekt**.

### Kanály upozornění (`notify.channel`)

| Hodnota | Co dělá |
|---|---|
| `osc9` | `terminalSequence` OSC 9 — Windows Terminal, ConEmu, WezTerm, iTerm2 |
| `toast` (výchozí) | WinRT toast přes `Windows.UI.Notifications` |
| `messagebox` | `MessageBox` v **odděleném** procesu (modální okno by jinak drželo hook do timeoutu) |
| `none` | nedělá nic |

Výchozí `toast` je **volba z měření, ne preference**. OSC 9 umí Windows Terminal, ConEmu,
WezTerm a iTerm2; měřicí stroj ale běžel ve VS Code (`TERM_PROGRAM=vscode`, `WT_SESSION`
neexistuje), takže tam OSC 9 nemá kdo zobrazit. WinRT toast se pod `powershell.exe`
(Windows PowerShell 5.1 — interpret, kterým se hooky spouští) načte a `Show()` projde;
**pod `pwsh` 7 ten typ vůbec neexistuje**, takže `toast` funguje jen na produkční cestě.
Kdo pracuje v terminálu, který OSC 9 umí, ať přepne na `osc9` — je levnější a nezávisí
na nastavení oznámení Windows.

---

## Známá omezení

Tohle nejsou nedodělky, ale hranice, které plugin **nemá jak** překročit. Patří sem,
aby si je nikdo nemusel objevit sám.

ℹ️ **Od 0.4.0 (`ZOPT-Q102`) hook `ask` nevydává.** Kde omezení níže říká „končí `ask`",
platí politika toho místa podle tabulky v [CHANGELOG 0.4.0](CHANGELOG.md) — ticho + audit,
nebo `deny`. Hranice samy (co hook nevidí) se tím nemění.

1. **Skript volaný souborem je pro hook neprůhledný.** Hook vidí jen příkaz, který
   nástroj spouští — `./cleanup.sh` nebo `pwsh -File deploy.ps1` propustí, i kdyby
   uvnitř byl `git reset --hard`. Obal s literálem (`bash -c "…"`) se rozebere,
   obal se souborem ne. Od 0.3.0 obal rozebírají **oba** hooky touž funkcí (`Get-ShellWrapperBody` v `_common.ps1`,
   `Z117-Q27`, `A117-N16`): `bash|sh|zsh -c`, `pwsh|powershell -Command`, `cmd /c` i za `sudo` / `env` / `&`, vnořeně;
   `secrets` navíc dekóduje `-EncodedCommand` (nejde-li to — proměnná, vadný base64 — `ask`). Do 0.3.0 `bash -c 'cat .env'`
   v hooku `secrets` mlčel. `Start-Process git -ArgumentList 'reset','--hard'` (pole bez závorek, druhý poziční argument,
   zkratky `-f` / `-a`, `-Verb RunAs` před programem) gate od 0.3.0 složí (`A117-N18`).
   ⚠️ **Mez 0.3.0 — rozbor obalu NENÍ úplný** (`Z117-Q29 = A`, Tom 2026-10-09: vydat bez dalších oprav, zbytek po jednom
   nálezu ve verzi 0.4.3 (GSD TASK-161) — ℹ️ do 0.3.1 tu stálo „0.3.1", pak „0.3.2", do 0.4.1 „0.4.1", do 0.4.2 „0.4.2" (vydání 0.4.2 nese jen opravu kopie a přesunu, GSD TASK-207) (vydání 0.4.1 nese jen
   `git branch -d`, GSD TASK-195, `AOPT-O29`); vývojovou verzi 0.3.1 (vydanou jako 0.4.0,
   `A179-O19`) převzala oprava kontejneru, omezení 11, GSD TASK-179;
   review `2026-10-09-review-amber-117-delta-05.md`). Výčet výše jmenuje tvary, které se rozeberou;
   neplatí „každý obal": část zápisů obalu, které shell skutečně spustí, sdílená funkce nerozpozná a oba hooky mlčí
   (`A117-N29`); hook `secrets` nerozebírá literál předaný příkazům, které text spouštějí — gate ano (`A117-N30`); nad
   stropem zanoření se tělo obalu nerozhoduje a nic se neptá (`A117-N31`).
   ➕ **A platí to i tehdy, když je ta cesta v proměnné** (0.1.11, nález Ada N49):
   `pwsh -File $p`, `bash $script` ani `Start-Process -FilePath 'pwsh' …
   -RedirectStandardOutput $log` nejsou spuštění obsahu proměnné — proměnná je tam
   **cesta**, ne kód. Rozdíl proti omezení 2 je právě tenhle: `-c $x` je kód, `-File $p`
   je soubor.
   ➕ **0.3.0 (H-a, `Z117-Q17` = varianta 1):** `& $m` / `& "$sp\x.ps1"` / `. $m` v PowerShell
   nástroji, kde **každá** proměnná hlavy má v **témže** příkazu **dřív** jediné přiřazení
   **literálem** (řetězec bez proměnné; z `$env:` jen `LOCALAPPDATA`, `TEMP`, `TMP`,
   `USERPROFILE`, `APPDATA`, `HOME`), se rozbalí a rozebere jako literální volání — tedy
   přesně podle tohohle omezení (skript souborem mlčí; `$x = 'git'; & $x reset --hard` je
   `deny`). Allow-list cest by nepokryl nic: tam, kde cestu brána zná, už mlčela. Nerozbaluje
   se: druhé přiřazení téže proměnné kdekoli (i v bloku, `[ref]`, `-OutVariable`, `foreach`),
   přiřazení v bloku nebo až po volání, statement, který **zapisuje** a proměnnou, literál
   nebo jméno skriptu jmenuje (`Set-Content $p …; & $p` — soubor se změní po kontrole), obal,
   který text spouští (`iex $x`, `Start-Process $x`, `bash -c "$x"`), a Bash nástroj — tam
   všechno zůstává `invoked` (`ask`). ⚠️ **Co to uvolňuje i bez přepisu** (`A117-N9`): destruktivní ocas
   v proměnné nebo poli (`$x = 'git'; & $x $y --hard`, `& $x @('reset','--hard')`) mlčí stejně jako literální
   `git $y --hard` už v 0.2.0 (proměnná v argumentu = audit) — v 0.2.0 se ptal jako `invoked`. Nad 46 příkazy s proměnnou v hlavě z transkriptů GSD
   (2026-09-05 → 10-06): 0.2.0 bez přepisu 45 `ask`, 0.3.0 bez přepisu **3 `ask`** (2× skript,
   který sám sebe přepíše, 1× hlava v jednoduchých uvozovkách).
2. **Obal, ve kterém se obsah proměnné SPUSTÍ, končí `ask`; hodnota a výraz končí
   auditem.** Od 0.1.11 (nález Ada N34, volba **(i)**) je rozlišovač ten, který se
   celou dobu tvrdil: rozhoduje, jestli se obsah proměnné **provede jako kód**.
   `ask` proto dávají `& $cmd`, `. $x`, `eval $cmd`, `bash -c "$x"`, `sh -c "$x"`,
   `cmd /c %X%`, `pwsh -c $x`, `Start-Process $x` i `iex $cmd`; auditem
   (`opaque:variable`, hook mlčí) končí **hodnota a výraz** — `"EXIT=$code"`,
   `$out | Select-String`, `[Math]::Truncate($x)`, `$TOOL git push`.
   🔴 **Do 0.1.10 to tak nebylo a README to říkalo nepravdivě.** Skutečný rozlišovač
   v kódu byl „PowerShell operátor `&`" proti všemu ostatnímu, takže `bash -c "$x"`
   spouštěl obsah proměnné úplně stejně jako `& $cmd` — a končil auditem.
   `-EncodedCommand` zůstává `ask` beze změny.
   ➕ **0.2.0 zužuje, co je „obal s proměnnou"** (TASK-106 bod 15): do 0.1.11 se
   `Test-Unexpandable` ptal nad **celým** vnitřkem obalu, takže `pwsh -Command "git status;
   Write-Host $x"` bylo spuštění proměnné — 41 ze 44 dotazů `invoked` ve vzorku fáze 1,
   pravých 0. Od 0.2.0 se vnitřek rozebere a `invoked` je jen statement, jehož **hlava**
   je proměnná nebo substituce (`bash -c "$cmd arg"`, `bash -c "echo hi; $cmd"`,
   `bash -c "$(cat cmd.txt)"`). Destruktivní literál uvnitř obalu je `deny` dál.
3. **Windows-first.** Handlery volají `powershell.exe`. Na Linuxu a macOS plugin
   nefunguje; portace by znamenala druhý běhový tvar, ne jen jinou cestu.
4. **Rozklad příkazové řádky je tokenizér, ne shell.** Rozdělení na `&&`, `||`, `;`, `|`
   respektuje uvozovky a escape znak podle shellu, ale neprovádí expanzi.
   🔴 **Věta „chyba směřuje k falešnému `ask`, ne k falešnému `allow`" tu stála a byla
   nepravdivá.** Vyvrátily ji nálezy G1–G3 review Amber (kolo 4): jakmile skener
   špatně určí, kde končí řetězec, spolkne zbytek řádku *do řetězce* — a to je
   falešné **allow**, ne `ask`. Platí tedy slabší a pravdivé tvrzení: chyba
   v **jednotlivém pravidle** směřuje k `ask`; chyba ve **skeneru** může propustit.
   Proto je skener jediný (`Split-Unquoted`) a proto má regresní invariant.
   Council nad ním **proběhl jen zčásti**: otázka na obaly se vrátila a všech sedm
   nálezů je opravených, otázka na **escapování uvozovek a zkratky parametrů**
   se nevrátila vůbec (poskytovatelé selhali — kvóta a chyby CLI, ne otázka).
   Ta část tedy councilem prověřená **není**.
5. **`git clean -X` bez `-x`** (tedy jen ignorované soubory) je `ask`, ne `deny` —
   `-fdX` je legitimní úklid buildu.
6. **Hook čte text příkazu, ne to, co z něj shell vyrobí.** `psql -c ('TRUN' + 'CATE TABLE x')`
   se skládá až za běhu; statický rozbor takový tvar nemá jak vidět. Totéž platí pro
   jakoukoli expanzi proměnných. Je to **hranice metody, ne nedodělek**.
   🔴 Do 0.1.9 tu stálo *„proto tvary s proměnnou končí `ask`, a ne `allow`"* — to už
   neplatí. Od 0.1.10 končí **auditem**, tedy plugin je nezastaví a rozhoduje o nich
   vrstva nad ním. Rozsah brány je rozhodnutí zadavatele (`T36-O5 A`), ne odhad
   pluginu — a nemá smysl ptát se 45× na to, kde jsou dva zásahy.
   🔴 **Věta *„cena za to je pojmenovaná: `Where-Object { … -or (git reset --hard) }`
   ho plugin propustí"* platila jen pro 0.1.10 a od 0.1.11 je ZRUŠENÁ** (nález Ada
   N35). Cituje se, ne maže: byla to skutečná cena a je poctivé, že šla vidět.
   Neplatí proto, že se ukázalo, že nutná nebyla — hlavu rozebrat pořád neumíme, ale
   destruktivní **literál** v ní vidět je, takže ho chytí token-test nad `Leaf.Raw`
   (viz omezení 21). Nezměnila se metoda, změnilo se pořadí: klasifikace už
   nerozhoduje dřív, než se kdokoli podívá na text.
7. **Timeout hooku propouští.** Když handler nestihne `timeout` z `hooks/hooks.json`,
   Claude Code ho na `PreToolUse` **neblokuje** — příkaz projde. Timeouty jsou proto
   nastavené vysoko nad naměřený studený start a hook nedělá nic, co by mohlo čekat
   na síť nebo na člověka. Doba ale roste s délkou příkazu: skript PowerShellu o 150
   řádcích s bloky `{ }` trvá gate ~6,2 s (0.3.0 ~5,5 s), bez bloků ~3,6 s (0.3.0 ~2,5 s;
   změřeno 2026-10-22, TASK-179). Výrazně delší skript v jednom volání může timeout 10 s
   překročit a projít bez verdiktu.
8. **Proměnná v pozici příkazu končí auditem, i když jde o výraz.** `[Math]::Truncate($x)`
   se nerozebere. Do 0.1.9 z toho byl `ask`; od 0.1.10 je to příčina `variable`, tedy
   audit. Přiřazení `$x = <příkaz>` je výjimka: rozebere se jeho pravá strana, takže
   `$x = git branch -D y` je pořád `deny`. Druhá výjimka (nález L1, **jen PowerShell**):
   čtení hodnoty — `$_`, `$var.Prop`, `$var[…]`, `$i++`, porovnání operátorem — nic
   nespouští a projde bez záznamu. Jakákoli **závorka** výjimku ruší. V Bashi výjimka
   neplatí: `$cmd -rf src` je tam příkaz.
   🔴 **Výjimka z výjimky je spuštění obsahu proměnné.** Operátory `&` a `.` a obaly
   `eval`, `bash|sh|cmd|pwsh -c`, `Start-Process $x` a `iex $cmd` obsah proměnné
   **spustí** — všechny nesou příčinu `invoked` a zůstávají `ask` (detail v omezení 2).
   Do 0.1.10 to platilo **jen pro `&`**; ostatní tvary končily auditem, přestože dělají
   totéž. Příznak se proto nese až do listu; bez něj by `bash -c "$x"` a `"EXIT=$code"`
   měly tutéž politiku.
   ➕ **Druhá výjimka je destruktivní literál pod nerozebratelnou hlavou** —
   viz omezení 21.
9. **Glob se posuzuje podle celé cesty; třída chráněná jménem u globu mlčí a zapisuje
   se do auditu** (0.2.0, TASK-106 bod 11; výroky 7 a 8 Amber 2026-09-12 v mandátu Toma).
   Do 0.1.11 tu stálo *„`*.json` se ptá"*: glob se srovnával jen se **jménem**, takže
   `head -25 .github/workflows/*.yml` a `ls docs/technical/*.json` končily dotazem
   (2 ze 3 dotazů `wildcardPath` ve vzorku fáze 1). Zapsaná mez, doslova podle výroku 7:
   > *U třídy chráněné **jménem** (`protectedBaseNames`) se glob nad adresářem **neptá**,
   > ale **zapisuje se do auditu** (`opaque`-styl záznam s klíčem příčiny):
   > `head .github/workflows/*.yml` nevyvolá dotaz, i když v tom adresáři `secrets.yml` leží.
   > Chráněno zůstává pojmenování souboru přímo a třída chráněná **cestou**
   > (`denyPathPatterns`).*
   > 🔴 *Spouštěč přehodnocení: jakmile k invariantu přibude fixture adresář.*
   Sémantika (N16, výrok 8): glob → regex nad **celou normalizovanou cestou**, `*` a `?`
   nepřekračují `/`, `**` ano, kotví se na hranici adresáře — tvar gitignore/pathspec,
   týž jako u `denyPathPatterns`. Glob **míří na chráněnou cestu** (a ptá se dál), když
   `denyPathPatterns` sedne doslova na jeho text (`ls ~/.ssh/*`, `cp *.pem x` — přípona je
   vzor cesty) nebo když jmenuje adresář kanonické cesty z `secrets.protectedPaths`
   (`cat ~/.aws/*` → `.aws/credentials`, `cat .claude/*` → `settings.local.json`).
   Záznam auditu má tvar `secrets:wildcardName`. Glob se pořád vyhodnocuje **jen tam, kde
   ho shell rozvine** (nález N26, 0.1.8): nad neuvozeným tokenem v pozici cesty u příkazu
   ze `secrets.pathCommands`; `git commit -m "**2**"`, `echo **2**` ani `Write-Host "**2**"`
   nejsou cesty.
   🔴 **`C1` (delta review Amber 2026-09-13, vada výroku 7):** glob, který na secret **míří
   vzorem**, není totéž co glob, který na chráněné jméno **narazí náhodou** — a první tvar
   0.2.0 obě třídy slil do auditu, takže `cat *.env` **mlčel** (regrese proti 0.1.11; v GSD
   `.env` nese pět secretů a `permissions.deny` kryje jen tool `Read`). Rozlišení je doslovné
   nad textem globu, bez čtení disku: **(c)** jméno globu sedne na `envFile.denyNames`
   (`*.env`, `*.env.local`), **(d)** glob bez zástupných znaků se rovná chráněnému jménu
   (`.env*` → `.env`, `*secrets.json` → `secrets.json`). Obojí → `ask` jako `*.pem`.
   ⚠️ **Pojmenovaná mez, která zůstává:** `cat *` (glob bez přípony) a `Get-Content .en?`
   (zástupný znak **uvnitř** jména) dnešní kód od `*.yml` nerozliší — končí auditem, ne
   dotazem. Cena je **různá podle interpretu** (`N40`): Bash `*` **nerozvíjí** soubory
   začínající tečkou, takže `cat *` v kořeni repa `.env` **nepřečte**; PowerShell
   (`Get-Content *`, `.en?`) ano — tam má mez v repu se secrety v `.env` konkrétní cenu.
   🔴 **Pro glob druhá vrstva neexistuje** (`N32`, revize Ady; **přeměřeno v 0.3.0**, H-d):
   pravidlo `permissions.deny` `Read(./.env)` Claude Code (2.1.286) zastaví v PowerShell
   nástroji **přímé** `cat .env` i `Get-Content .env`, ale **ne** `Get-Content .en?`,
   `head -1 .env`, `sed -n 1p .env` ani `Get-Content (Get-ChildItem … "*.env")` — změřeno
   návnadou (falešný soubor v dočasné složce, pravidlo jen v `--settings` běhu, bez
   uživatelského nastavení; Bash nástroj v tom běhu k dispozici nebyl, takže **nezměřen**).
   Věta *„`permissions.deny` kryje jen nástroj `Read`"* do 0.2.0 tak byla příliš silná pro
   přímé čtení, ale na `cat *` / `.en?` druhá vrstva opravdu nedosáhne — a to byl přesně
   důvod, proč byla `C1` skutečná regrese; auto-mode klasifikátor není pravidlo, na které se dá spoléhat
   (12 zásahů za měsíc, 0 za poslední tři sessions; z klasifikátoru nejde vyčíst, co
   zastaví). **Právě proto je u téhle meze spouštěč** — a má dvě cesty ven, ne jednu:
   ① fixture adresář u invariantu (varianta ① bodu 11, rozhodnutí závislé na disku),
   ② kritérium **měřitelné v textu** (Ada, revize §K): *vzor doslova vypisuje jméno chráněného
   souboru, ne jen jeho příponu* — `.en?` vypisuje tři ze čtyř znaků jména `.env`, `*.yml`
   ze `secrets.yml` nevypisuje ani jeden znak jména, jen příponu. Je to táž rodina jako
   podmínky (c) a (d) u `C1`, bez čtení disku. Neprovedeno v 0.2.0 — zapsáno, aby fixture
   adresář nebyl jedinou cestou.
10. **SQL, které v příkazu není vidět, se ZAPÍŠE DO AUDITU a pustí dál.**
    `psql -f migrace.sql`, `sqlcmd -i migrace.sql`, `psql -h prod < drop.sql`,
    `psql -h prod <<< $SQL` i `cat migrace.sql | psql` — obsah souboru ani roury hook
    nečte, takže rozsah nezná; od 0.1.9 z toho **není dotaz**, ale řádek v auditu
    (rozhodnutí `T-10 A`). **V téhle třídě nezůstal ani jeden dotaz** — změřeno nad
    0.1.11:

    | tvar | rozhodnutí | tvar v auditu |
    |---|---|---|
    | `psql -f m.sql`, `psql -h prod < drop.sql`, `psql <<< $SQL` | ticho | `sqlFromFile` |
    | `cat drop.sql \| psql -h prod` | ticho | `sqlFromPipe` |
    | `$sql \| psql -h prod` | ticho | `opaque:variable` *(hlava je proměnná)* |
    | `echo "DROP TABLE x" \| psql -h prod` | **deny** | — *(literál je vidět)* |

    Literál z `echo "…" | psql` i z `psql <<< "DROP TABLE x"` se rozebere.
    🔴 **Do 0.1.10 tu stálo *„končí `ask`"* a bylo to nepravdivé** — a o pár obrazovek
    výš to táž README říkala správně (nález Ada N30).
    🔴 **A od 0.1.11 platí navíc druhá věta, která tu chyběla úplně** (nález Ada N28):
    **viditelné destruktivní SQL vedle `-f`, `<` nebo `<<<` je `deny`.**
    `psql -h prod -c "DROP TABLE x" < /dev/null` i `psql -h prod -f m.sql -c "DROP TABLE x"`
    končí `deny`, ne auditem. Do 0.1.10 stačilo k libovolnému destruktivnímu `-c`
    přilepit `< /dev/null` a brána se neprovedla vůbec — příznak „ze souboru" se
    vyhodnocoval **dřív** než pravidlo. Audit se od 0.1.11 uplatní až tehdy, když
    nic viditelného nestřílí.
    ➕ **Platí to i pro `dropdb`** (nález Amber A-1, opraveno v témž vydání):
    `dropdb -h prod mydb < /dev/null` i `dropdb -h prod mydb -f x.sql` končí `deny`.
    Byla to táž třída o řádek níž — destruktivnost totiž nenese jen **text SQL**, ale
    i **jméno programu** (`dropdb`) a `dotnet ef database drop`, a první oprava
    podmínila audit jen tím textem. *„Vyhodnotit výjimku až po pravidle" nestačí —
    musí se vyhodnotit po **celém** pravidle.*
11. **Příkaz uvnitř kontejneru se pravidly nad cestami a gitem neposuzuje — DB pravidlem ano.**
    To, co se spustí *uvnitř* kontejneru (`docker|podman exec|run`), se pravidly nad cestami
    a gitem neposuzuje. Důvod je věcný: `/tmp` v obrazu není pracovní strom Toma, takže by
    pravidlo „mazání mimo povolené složky" blokovalo běžnou práci — a brána, která blokuje
    běžnou práci, se do týdne vypne. Vědomé rozhodnutí kola 4, ne opomenutí.
    🔴 **Do 0.3.1 tu stálo, že destrukce databáze v kontejneru je krytá** (*„`docker exec -i db psql -h prod -c "DROP TABLE x"`
    končí `deny` jako každý jiný `psql`"*). **Nebyla:** platilo to jen pro tělo heredocu a rouru do klienta; s `-c` i `dropdb`
    0.3.0 **mlčela** — i proti vzdálenému hostiteli (měření Amber 2026-10-15, GSD TASK-179, případy 17–24).
    ✔️ **Od 0.4.0 (GSD TASK-179, `AOPT-O24`–`O27`):** vnitřní příkaz kontejnerového obalu posuzuje **DB pravidlo** — tatáž
    destruktivní množina jako na hostiteli (SQL `DROP TABLE|DATABASE|SCHEMA`, `TRUNCATE`, `DELETE` / `UPDATE` bez `WHERE`;
    `dropdb`, `dotnet ef database drop`, `sqllocaldb delete`) → **`deny` vždy**, místní i vzdálený hostitel (`AOPT-O26` +
    `ZOPT-Q102`: v kontejneru se `allow` z `gate.dbDestroyLocal` nikdy nepoužije; review Amber A3 — do této opravy tu stálo
    *„místní = `ask` podle `gate.dbDestroyLocal`"*, verdikt vývojové verze před `ZOPT-Q102`).
    Rozbor zná `docker`, `podman` i `podman-remote`, `exec` i `run` (i `--entrypoint`), management podpříkaz `container exec|run`, compose (`docker compose`,
    `podman compose`, `docker-compose`, `podman-compose`), globální volby před podpříkazem i za ním (podman), `podman exec
    --latest|--cidfile`, vnořený `bash -c`, heredoc a rouru do klienta a obal za `sudo` / `env` / `timeout`. Volbu s hodnotou
    bere z dokumentace CLI (docker/cli v29.9.0, docker/compose v5.6.0, podman v6.1.3, podman-compose 1.6.0); volbu, kterou
    nezná, čte **oběma způsoby** (s hodnotou i bez), takže budoucí volba nic neschová; tělo heredocu a roury se posoudí pro
    každé čtení obalu a platí nejpřísnější verdikt. Hostitel se bere z **vnitřního**
    příkazu a z proměnných prostředí, které mu obal předává (`-e PGHOST=…`; průchozí `-e PGHOST` bere hodnotu z téhož
    příkazu — prefix `PGHOST=…`, `export`, `$env:PGHOST = …`, i v dekódovaném `-EncodedCommand`; `--env-file` a hodnotu ze
    session hook nevidí → v kontejneru stejně `deny`),
    **nikdy z voleb obalu** (`-H` enginu, `run -h` = jméno kontejneru) — s jednou výjimkou z 0.3.0: `dotnet ef database
    drop|update` se jako dřív posuzuje i nad **celým** příkazem obalu, takže tam volba obalu `-h` / `--host` může vyjít jako
    vzdálený hostitel a dát `deny` (přísněji, ne tišeji; uvolnění by měnilo verdikt 0.3.0). Jiná CLI, která spouštějí
    příkaz v kontejneru (`kubectl exec`, `oc`, `nerdctl`) nebo jinde (`podman machine ssh`, `podman unshare`), rozbor nezná — mimo třídu 0.4.0 (kandidát na další vydání, GSD TASK-161). Stejně jako
    na hostiteli se nerozebírají obaly `su -c`, `gosu`, `runuser` (další obalové programy, `A117-N33`, TASK-161) — `docker exec db
    su postgres -c "dropdb x"` proto dál mlčí. Proměnné `PGHOSTADDR` / `SQLCMDSERVER` (i `PGHOST`, `PGSERVICE`,
    `PGSERVICEFILE`, `PGSYSCONFDIR`, `PSQLRC`) čte od 0.4.0 rozhodnutí `allow` na hostiteli: jméno v textu příkazu nebo
    neprázdná hodnota v prostředí hooku = `deny` (CR-Q7, CR-R8; do 0.3.0 se nečetly — review Amber A3).
    ✔️ **Mez hostitele z 0.3.0 zavřena v 0.4.0:** přiřazení proměnné prostředí, jejíž hodnota je substituce příkazu, před
    SQL klientem (`PGHOST=$(…) psql …`) rozbor prefixu rozdělil a destruktivní příkaz mlčel. Od 0.4.0 hodnota přiřazení
    s `$(` není prosté slovo → `deny` (`opaque:shellWord`; CR-AA1, `A179-O9`, omezení 27). Obaly `su -c` / `gosu` /
    `runuser` zůstávají GSD TASK-161 (`AOPT-O29`).
    Heredoc do shellu v kontejneru (`docker compose exec -T db bash <<EOF`) se rozebere **jen DB pravidlem**; tvar, který
    starší průchod obaly rozbalil už v 0.3.0 (`docker exec -i c sh <<EOF`), má dál všechna pravidla jako v 0.3.0 — ale i tam
    platí zákaz `allow` z `gate.dbDestroyLocal` a hostitel z `-e` obalu. Cíl kontejneru zapsaný substitucí (`$(docker ps -q)`,
    zpětné apostrofy, závorka PowerShellu) se čte jako jeden token (slepuje se jen uzavřená substituce z textu, který
    hook rozebírá — hlavní příkaz, tělo vnořeného shellu i dekódované `-EncodedCommand`, každý svými pravidly escapu;
    závorky se párují bez ohledu na uvozovky i s nimi; kvotovaná závorka v hodnotě volby cíl nespolkne; rozbor substitucí má
    strop práce na jeden běh hooku — po jeho překročení cíl nemusí být přečtený celý a příkaz s destruktivním DB literálem
    dostane `deny` (jméno DB nejde přečíst; do 0.3.0 `ask`); zkratky dlouhých voleb `podman-compose` (argparse,
    `--entry` = `--entrypoint`) se rozvinou, je-li zkratka jednoznačná. Tvar v kontejneru **nikdy** nedostane `allow` z `gate.dbDestroyLocal` (ani s výčtem DB a hostitelů).
    Text pod nerozebratelnou hlavou uvnitř kontejneru (`sh -c "$PSQL -c '…'"`) s destruktivním DB literálem = `deny`
    (`dbDestroyContainerOpaque`).
    Heredoc do interpretu (`python`, `node` …) v kontejneru s destruktivním DB literálem = `deny` (volání `truncate(` není SQL;
    tvar, který rozbalovala už 0.3.0 — `docker exec -i app python3 <<EOF` — má navíc dál verdikt 0.3.0);
    `-EncodedCommand` v kontejneru se dekóduje a tělo jde DB pravidlem; nedekódovatelné = politika `gate.opaque.encoded`
    jako na hostiteli (výchozí ticho + audit).
    ℹ️ Do této opravy (review Amber A3) tu u čtyř posledních tvarů stálo `ask` — verdikt vývojové verze před `ZOPT-Q102`.
    ⚠️ **Mez — dvě tabulky obalu:** starší průchod obaly (`Get-WrapperTail`, sdílený s hookem `secrets`) zůstal beze změny,
    aby se nezměnil žádný verdikt 0.3.0 (`AOPT-O25`). Proto: hook `secrets` uvnitř kontejneru za globální volbou nebo
    management podpříkazem dál mlčí (kontrolní řádky `tests/fixtures/task179-secrets.json`), a obal za prefixem
    (`sudo docker exec …`) posuzuje vnitřní příkaz **všemi** pravidly gate jako v 0.3.0 — kontrolní řádek „sudo před exec".
    Sjednocení obou tabulek je kandidát na další vydání (poznámka v GSD TASK-161).
    ➕ **Rozhodnuto 2026-09-12 (TASK-106 bod 3, výrok 3 Amber v mandátu Toma): přiznat
    jako omezení, neopravovat.** Doslova:
    > 🔴 *Spouštěč přehodnocení: první session, která uvnitř kontejneru sahá na adresář
    > namountovaný z hostitele. Do té chvíle je cesta v obrazu cizí strom a brána nad ním
    > nemá co chránit.*
12. **Krátká absolutní cesta `/xxx` končí `ask`.** `rm -rf /srv` je od `/s` `/q` `/f`
    (přepínače `cmd`) k nerozeznání, takže se rozsah nezná. `rm -rf /srv/data` je `deny`.
    ✔️ **Od 0.2.0 to hláška říká** (TASK-106 bod 4, tvar `shortAbsolutePath`) — do 0.1.11
    mluvila o „mazání se vstupem z roury". Rozhodnutí `ask` se nezměnilo.
13. **Seznam interpretů je na dvou místech.** `gate.codeInterpreters` v konfiguraci čte
    větev heredocu; větev pro `-c` / `-e` v `Get-CommandLeaf` má týž seznam natvrdo.
    ✔️ **Od 0.2.0 to hlídá brána, ne paměť** (TASK-106 bod 1): test tvrdí **rovnost**
    obou množin a **neprázdnost** obou stran (N15 — „prázdná = prázdná" by byla
    neviditelná zelená). Přidat `lua` jen do konfigurace sadu zčervená. Protažení
    konfigurace do `Get-CommandLeaf` (refaktor podpisů) zůstává v backlogu TASK-106 —
    brána kryje tutéž škodu.
14. 🔴 **Escapování uvozovek a zkratky parametrů PowerShellu nebyly prověřeny councilem
    — je to VERIFIKAČNÍ DLUH, ne odložená funkce.** Zapsáno 2026-09-12 (TASK-106 bod 5),
    doslova: *council nad escapováním uvozovek a zkratkami parametrů PowerShellu
    neproběhl — codex CLI chyboval šestkrát, gemini vyčerpal denní kvótu, nvidia vracela
    HTTP 504; kontrolní otázka prošla, takže padala ta konkrétní otázka nebo limit. Opravy
    v těch dvou oblastech stojí na review a vlastních testech, ne na nezávislém
    protihráči.* **Spustit hned, jak kvóta naběhne.**
15. 🔴 **`cmd /c` se rozebírá s escapem hostitelského shellu — je to OBCHÁZENÍ
    `deny` → `allow`, ne kosmetika.** Skutečný escape `cmd.exe` je `^` a ten skener
    nezná, takže příkaz escapovaný po způsobu `cmd` může projít. `bash -c` a `pwsh -c`
    se přepínají správně (nález I2) a od 0.1.6 i tělo heredocu (`bash <<'EOF'`,
    nález K3), `cmd` ne.
    ➕ **Rozhodnutí 2026-09-12 (TASK-106 bod 2, výrok 9): prozatímně se NEOPRAVUJE.**
    Změřeno nad 11 861 příkazy z 73 transkriptů GSD (2026-08-14 → 09-12): `cmd /c`
    **2×, obojí 2026-08-23 — před vznikem pluginu** (2026-09-05); od vzniku pluginu
    **N = 0**. Spouštěč přehodnocení, doslova: *první session, ve které se `cmd /c`
    vyskytne (N > 0).* Historické výskyty ho sepnout nemohou — měří období, kdy brána
    existuje.
16. **Toast zatím nikdo neviděl.** Kanál `toast` je vybraný měřením prostředí, ale živá
    zkouška (skutečné okno na obrazovce) proběhne až při zapojení. Když se toast neukáže,
    správná odpověď je přepnout `notify.channel` na `none` s uvedeným důvodem, ne tvrdit,
    že upozornění fungují.
17. ✔️ **Blok s ocasem — OPRAVENO v 0.2.0** (TASK-106 bod 6, výrok 2 Amber v mandátu
    Toma). Do 0.1.11 se tělo `{ … }` hledalo jen tehdy, když jím statement **končil**,
    takže `if ($x) { rm -rf src } else { git status }`, `try { … } catch { … }`
    i `{ … } # poznámka` prošly **nerozebrané, tedy `allow`** — stará díra (nález K2),
    ne regrese. Od 0.2.0 se rozebírají **všechny** bloky statementu. ⚠️ Cena je
    **neznámá** (bod nemá vzorek — `n = 0` říkalo, že brána tvar nezachytila, ne že se
    nepoužívá); rozhodnutí stojí na asymetrii chyb: falešný blok se projeví hned a změří,
    díra ne. Kontrolní skupina v sadě: `if ($x) { git status } else { git log }`,
    `try { dotnet build } catch { … }`, `ForEach-Object -Begin { $i = 0 } -Process { $i++ }`
    se ptát nesmějí.
18. **Příkaz jako argument vzdáleného shellu končí `ask`, ne `deny`.** `ssh host "rm -rf /"`
    se spustí na cizím stroji, kde pravidla nad cestami neplatí — rozhoduje proto člověk
    (nález Ada N21, opraveno v 0.1.7). `ssh host` a `ssh -T git@github.com` zůstávají
    `allow`, aby běžná práce přes ssh nekončila dotazem. Totéž platí pro `ssh prod <<EOF`:
    do 0.1.9 sdílel jednu podmínku s `python <<EOF`, od 0.1.10 jsou to dvě různé věci —
    kód interpretu jde politikou `opaque.interpreter`, cizí stroj zůstává dotazem.
19. 🔴 **Co audit NEVIDÍ.** Od 0.1.10 propadá nerozebratelný tvar do normálního toku
    oprávnění Claude Code — a to znamená, že o něm **rozhoduje vrstva nad pluginem**
    (klasifikátor auto režimu, `permissions.allow` / `permissions.deny` projektu).
    `$TOOL git push` tedy neběží „bez brány", ale běží **pod jinou** — a plugin o ní
    nic netvrdí. Řádek v `gate-audit.jsonl` říká, že se tvar objevil; **neříká, jestli
    se provedl**. Kdo chce vědět to druhé, musí se zeptat Claude Code, ne pluginu.
    🔴 **A v `bypassPermissions` žádná taková vrstva není** (přiznáno v 0.1.11,
    rozhodl Tom `2026-09-08/T36-Q7 = A`). Audit tam znamená „prošlo bez druhé
    kontroly", ne „rozhodne o tom Claude Code". Řádek to proto říká sám: nese
    `"decision":"allow-bypass"` místo `"allow"`. **Nic se kvůli tomu neblokuje** —
    kdo si zapne bypass, ten si ho zapnul; evidence jen přestává tvrdit něco, co
    v tom režimu neplatí.
20. **Destruktivní volání v kódu interpretu se hledá TOKENEM, ne parserem.**
    `gate.interpreterDestructiveTokens` je seznam řetězců a porovnává se
    **case-sensitivně** prostým výskytem v těle. Z toho plyne obojí: `python -c
    "shutil.rmtree('x')"` se ptá, a `python -c "getattr(shutil, 'rm' + 'tree')(x)"` ne.
    Rozbor kódu Pythonu ani JavaScriptu tenhle plugin nedělá a dělat nebude — proto je
    seznam **konfigurace**, ne pravidlo v kódu.
    🔴 **`DELETE FROM` v tomhle seznamu schválně NENÍ** (0.1.11, nález Ada N50), zatímco
    v `gate.rawDestructiveTokens` je. Není to nedůslednost, je to asymetrie s důvodem:
    tělo interpretu běžně nese SQL řetězce **s `WHERE`**, které token-test ověřit
    neumí, takže by `DELETE FROM` vyrobil dotaz nad běžnou prací. U nerozebratelného
    tvaru (omezení 21) o obsahu nevíme nic jiného, takže je `ask` levný.
21. **Destruktivní literál pod nerozebratelnou hlavou končí `ask` — token, ne parser.**
    (0.1.11, nález Ada N35.) Je-li příčina `variable`, `heredocUnterminated` nebo
    `depth` a v `Leaf.Raw` se vyskytne řetězec z `gate.rawDestructiveTokens`, hook se
    zeptá. `ask`, ne `deny`: hlavu rozebrat neumíme, takže kontext neznáme —
    `$SUDO git reset --hard` může být cokoli. Porovnání je stejné jako u omezení 20:
    `IndexOf`, ordinálně, case-sensitivně, žádný parser. Cena nad výpisem 46 skutečných
    dotazů ze 7. 9.: **0** — žádný z nich token nenese.
    ⚠️ **Co to nechytí:** literál složený až za běhu (`$a = 'git reset'; "$a --hard"`),
    protože platí omezení 6. Je to zúžení díry, ne její uzavření.
22. **Chráněné jméno se posuzuje jen v pozici cesty; mimo ni hook mlčí** (0.2.0,
    TASK-106 bod 12 + N-H1/N-H3/N-H4/N-H6). Do 0.1.11 byl kandidátem každý token
    s tečkou a každý řetězec v uvozovkách — `$_.Key` i `SelectOption.Key` (identifikátory
    s příponou `.Key`) končily `deny secretFile` (3 ze 7 `deny` ve vzorku fáze 1, včetně
    měřicího příkazu), próza v těle heredocu se jmény souborů taky. Pozice cesty od 0.2.0:
    cíl přesměrování (`< x`, `> x`, `2> x`), hodnota `--opt=x`, poziční argument příkazu ze
    `secrets.pathCommands`, argument zapisového příkazu ze `secrets.writeCommands`, a u
    **ostatních** příkazů jen token, který **vypadá jako cesta** (lomítko, `~`, `%`, tečka
    na začátku, `id_*` nebo přesné chráněné jméno — `openssl -in server.key` je `deny` dál).
    Tělo heredocu s datovým hostem (`cat >> x <<EOF`, `git commit -F - <<EOF`,
    `secrets.dataHeredocHosts`) jsou data; tělo pro shell, interpret nebo neznámý host se
    rozebírá dál. **Zápis** je od 0.2.0 vlastnost kandidáta (cíl `>`, argument `tee` /
    `Set-Content`), ne příkazu — `cat ~/.claude/settings.json 2>/dev/null` už není „zápis
    do souboru, kterým se brána vypíná".
    ⚠️ **Mez zúžení:** soubor se secrets předaný **nelistovanému** čtecímu programu pod
    jménem, které v `protectedBaseNames` není (`some-tool config.pem`), od 0.2.0 projde.
    ✔️ **Od 0.3.0 jsou v `secrets.pathCommands` nástroje na klíče** (`Z117-Q6 = A`, Tom
    2026-10-01): `openssl`, `ssh-keygen`, `keytool`, `certutil`, `gpg` — jejich poziční
    argument se posuzuje širokým testem cesty, takže `openssl rsa -in private.pem`,
    `ssh-keygen -y -f key.pem`, `keytool -list -keystore app.jks`, `certutil -dump cert.pfx`
    i `gpg --decrypt x.gpg` jsou `deny`; `openssl version` a `ssh-keygen -t ed25519 -C x`
    mlčí. Do 0.2.0 tu stálo, že rozdíl mezi `openssl -in server.key` (`deny`) a
    `openssl -in private.pem` (projde) je v seznamu jmen, ne v nástroji (`N38`) — pro tyhle
    nástroje to už neplatí; pro **ostatní** nelistované programy ano. Rozšíření je dál
    konfigurace (`secrets.pathCommands` pro program, `secrets.protectedBaseNames` pro jméno).
    ➕ **0.3.0 (`Z117-Q16`):** do pozice čtení patří i `@<cesta>` (`curl -d @.env`,
    `-F f=@.env`, nález N-D) a token se strženou závorkou seskupení (`Get-Content
    (Get-ChildItem .env)`, nález N-C); obsah `( … )` / `@( … )` se rozebírá jako podpříkaz.
    N14 drží: `< ~/.ssh/id_rsa`, `--file=~/.ssh/id_rsa`, cesta v rouře i přes `xargs`
    a heredoc pro `bash`/`python` s příkazem čtoucím secret jsou `deny` dál.
23. **Jméno citlivé proměnné „jen jako text" je UZAVŘENÝ výčet** (0.3.0, H-g, `Z117-Q14`,
    výčet `Z117-Q22`). Hook mlčí, jen když je **každý** výskyt jména (`$X`, `${X}`, `$env:X`,
    `env:X`, `%X%`, `GetEnvironmentVariable("X")`) textem podle čtyř řádků: Bash `'…'`, Bash
    `"…"` s `\$` (každý `$` v tom řetězci escapovaný), PowerShell `'…'` (i typografické
    apostrofy, `''`), PowerShell `"…"` se `` `$ `` — a to **jen ve vzoru** `grep`/`egrep`/
    `fgrep`/`rg`/`git grep` (první poziční argument nebo `-e`) a `Select-String` (`-Pattern`
    nebo první poziční), s povolenými přepínači (`rg --pre`, `git grep --textconv` text
    spustí), v **jediném** statementu bez seskupení, bloku a substituce, a s rourou jen do
    programu, který nic nespouští (`head`, `tail`, `sort`, `uniq`, `wc`, `cut`, `Select-Object`,
    `Sort-Object`, `Measure-Object`, `Out-Null`). Cokoli jiného — `echo`, vnořený shell, `eval`,
    `sed …/e`, `envsubst`, `awk system()`, `xargs`, heredoc, here-string, smíšený řádek — je
    jako 0.2.0 (`ask`). Pravidla uvozování: Bash manuál § Quoting, ShellCheck SC2016,
    `about_Quoting_Rules`. ⚠️ **Mez, která zůstává** (`Z117-Q15`, otevřená třída): `awk
    'BEGIN{print ENVIRON["API_KEY"]}'`, `python -c "…os.environ['API_KEY']…"`, `declare -p
    DB_PASSWORD` hodnotu přečtou a hook **mlčí** — rozšíření detekce není výčet „jen text".
    Dominantní příčina dotazů `envVarRead` (23 z 37 změřených) je **přiřazení** hodnoty
    citlivé proměnné a její předání dětskému procesu — to H-g neřeší (kostra v GSD, `A117-O6`).
24. **Jmenující výjimka posuzuje text, ne prostředí** (0.3.0, položka 7). `ls .env` mlčí,
    protože `ls` jen vypíše jméno — za předpokladu, že `ls` je opravdu `ls`. Zastínění
    v **témže** příkazu (funkce, alias, `PATH`, `source`, `Import-Module`, `hash -p`) výjimku
    ruší; zastínění **dřívějším** příkazem téže session nebo profilem shellu hook nevidí —
    shell drží stav mezi příkazy. Hlava s cestou (`./ls`, `C:\x\git.exe`) výčet není.
25. **Ochrana konfigurace pluginu platí jen pro nainstalovanou kopii** (0.3.0, `Z117-Q23`). Rozhoduje text cesty
    (`.claude/plugins/` v absolutní cestě, nebo `hooks/` právě běžícího pluginu), ne disk: junction ani symlink hook
    nerozpozná; existující jméno 8.3 (`CLAUDE~1`) rozvine `GetFullPath`, takže se pozná (změřila Amber, `A117-N11`).
    Zápis do vývojového klonu, který neběží, se neptá — chrání ho sady, review a tag.
    **Relativní cíl v příkazu, který mění adresář** (od 0.4.2, GSD TASK-207; `Z117-Q23 = A`): doslovný `cd` / `chdir` /
    `Set-Location` / `sl` s absolutním cílem (`cd W:/dev/x`, v Bashi i `cd /w/dev/x`) se přečte a relativní cíl se posoudí
    vůči **každému** adresáři, kde může příkaz skončit — cwd hooku i cíl každého takového `cd` (sjednocení: `cd` v podmínce
    `&&` / `||` i `cd`, který selže, nic neskryje). `cd W:/dev/x; cp x.json hooks/hooks.json` proto mlčí,
    `cd <kopie pluginu>; cp x.json hooks/hooks.json` je `deny`. **Čte se jen příkaz z povoleného výčtu** (`AOPT-O44`):
    statementy oddělené `;`, `&&`, `||` a koncem řádku, každý s prostým názvem příkazu na začátku (ne `eval`, `source`, `exec`,
    `env`, `sudo`, `xargs`, `time`, shell, `iex`, `Invoke-Command`, `Start-Process`, `New-PSDrive`, `subst`, `pushd` …) a
    argumenty se slovy, uvozovkami, globem, proměnnou a přesměrováním; bez závorek, složených závorek, roury, samostatného `&`,
    zpětného apostrofu, v PowerShellu bez `@`, `[ ]`, `::` a `$(` (ani v uvozovkách), v Bashi bez `\` (ani v uvozovkách), `#`, `<<` a substituce, nikde znak mimo ASCII ani `^` (brána Grace `S042-N13`); cíl `cd` jen z písmen, číslic, mezery a `. _ - / :` (dvojtečka jen za písmenem disku a žádná část nekončí tečkou ani mezerou — Git Bash a Windows by takový pravopis četly jako jinou složku; delta Grace `S042-N22`) a jen takový, který na disku v době, kdy hook běží, míří tam, kam je napsaný (ne jméno 8.3, junction / symlink, disk `subst` ani síťový; `/code-review` kolo 3 CR-13 – CR-15). **Doslovný `cd` uvnitř
    závorek ani za ne-prostou hlavou se nečte — verdikt jako 0.4.1** (`AOPT-O45`). **Doslovný `cd` se čte jen, když před ním stojí
    jen statementy `cd`** — jiný statement před ním ani za ním (`New-Item`) může cíl na disku založit nebo nahradit (odkaz, `subst.exe`), proto = verdikt
    jako 0.4.1 (brána Grace `S042-N14`, `AOPT-O52`; `New-Item` / `ni` mezi zakázanými hlavami, delta Grace `S042-N23`, `AOPT-O53`). Jakýkoli jiný `cd` (`pushd` / `popd`,
    relativní cíl, `cd -`, `~`, proměnná, `cd..` PowerShellu) a každý příkaz mimo výčet drží chování 0.3.0: relativní
    `hooks/hooks.json` a `hooks/config/*` jsou chráněné kdekoli. ℹ️ Do 0.4.2 platilo chování
    0.3.0 pro každý doslovný `cd`. ⚠️ **Meze (i v 0.4.1; kandidáti 0.4.3, GSD TASK-161, `AOPT-O43`):** změnu adresáře, jejíž
    slovo v textu nestojí (`iex "Set-Location …"` bez jiného `cd`, `cd..` PowerShellu jako jediná změna), hook nevidí;
    v nejistém příkazu se relativní cíl posoudí jen vůči cwd hooku — mimo `hooks/hooks.json` a `hooks/config/*` (např.
    `hooks/scripts/…` pod kořenem běžícího pluginu) se doslovný cíl `cd` vedle nečitelného `cd` neuplatní (CR-5); tělo
    obalu (`bash -c "…"`, `pwsh -Command "…"`) se čte bez adresáře vnějšího `cd` (CR-6); cíl zápisu v Bashi ve tvaru
    Git Bash `/x/…` se na disk `X:/…` nepřevádí (jen cíl `cd`, CR-7); jméno zdroje s proměnnou (`cfg/$N`) se bere jako
    doslovné jméno, i když kopie míří do chráněného adresáře (CR-8); rekurzivní kopie do kořene projektu zapsaného výrazem
    bez `$` (`-Destination (Get-Location)`) se jako kořen nepozná (CR-2b); příkaz za `then` v Bashi se jako příkaz kopie
    nečte (CR-4b); relativní `.env.*` za doslovným `cd` jinam se posoudí jako trackovaný / netrackovaný podle cwd hooku (CR-12, nezměřeno fixturou); příkaz o desítkách KB hook nedoběhne do timeoutu 10 s (CR-17; 40 KB ≈ 33 s i v 0.4.1; → 0.4.3 (první položka), `ZSIN-Q3 = A`); `"cd"`, `cd..`, `cd/d`, `c^d` bez jiného doslovného `cd` hook jako změnu adresáře nepozná (CR-18); tělo obalu včetně `bash.exe` / `sh.exe` nedědí vnější `cd` (CR-19); absolutní cíl zápisu jiným pravopisem (jméno 8.3, typografické uvozovky, `^`) chráněný vzor mine (CR-20); disk se kontroluje v době, kdy hook běží — proces spuštěný dřív (na pozadí) ho může změnit mezi kontrolou a `cd` (`S042-N14`); výčet nevidí změnu adresáře uvnitř funkce, aliasu nebo skriptu volaného jménem (prostá hlava; `S042-N15`) ani externí nástroj volaný jménem, který z cíle udělá odkaz (`S042-N23`).
    **Cíl kopie / přesunu / přejmenování je od 0.3.0 zápis** (`Z117-Q25`; do 0.3.0 díra — `cp x .claude/settings.json`
    mlčel): `-Destination` (i zkratky a `-Destination:`), `-t` / `--target-directory`, jinak poslední poziční argument;
    adresářový cíl se skládá se jménem zdroje; když jméno zdroje určit nejde (glob, celý adresář, rekurze `-r`/`-a`/
    `-Recurse`/`/E`/`/S`/`/MIR`, `x/.`), dosadí se do cílového adresáře každé chráněné jméno (`cp cfg/* .claude/` = `ask`,
    `cp -r src dist` mlčí); `xcopy`, `robocopy` a `Rename-Item`/`ren` (adresář zdroje + nové jméno) taky (`A117-N15`).
    Adresář se přesune / zkopíruje i **bez** přepínače rekurze — `mv src/.claude .`, `mv cfg .claude`, `Rename-Item cfg
    .claude`, `xcopy cfg .claude /Y` (obsah adresáře) = `ask`; `cp` / `Copy-Item` bez rekurze adresář nepřenese. Cena:
    `mv x.json .claude` se ptá — hook nepozná, jestli `.claude` existuje (jinak by šlo o přejmenování adresáře).
    Za neznámé jméno zdroje platí i (`A117-N22`–`N24`): každá zkratka `-Recurse` v PowerShellu (`-r`, `-re` …; `-Recurse:$false`
    rekurze není), zdroj z roury (`Get-ChildItem cfg | Copy-Item -Destination .claude`, `… | Rename-Item -NewName
    settings.json` — nové jméno se zkusí ve všech chráněných adresářích), zdroj jako výraz nebo proměnná (`-Path (…)`, `$x`),
    zástupné znaky `[…]` a Bash `{a,b}`. **Glob v cíli** (`cp x.json .claude/settings.js*`) se sonduje adresářem před prvním
    segmentem se zástupným znakem — mez „glob v cíli" z kola 03 je tím zavřená. Rekurzivní kopie s neznámými jmény do
    **kořene projektu nebo domova** (`cp -r ../sablona/. .`, `cp -r X/. ~`, `robocopy X . /E`, `Copy-Item X\* $HOME -Recurse`)
    se ptá na `.claude/settings*.json`, `.claude/sinogard-hooks.json` a nainstalovanou kopii pod nimi; `cp -r src .` mlčí.
    ⚠️ **Mez:** jiný předek chráněného adresáře (`cp -r X/. ..`, `cp -r X/. /c/Users`) se nesonduje — sonda `.claude/…` pod
    každým cílem by ptala i u `cp -r src dist`. Seznam sondovaných jmen je pevný (`settings*.json`, `sinogard-hooks.json`,
    `hooks.json`, `defaults.json`): jméno, které projekt přidá do `selfProtectPathPatterns` přepisem, chrání přímá kontrola,
    sonda kopie s neznámým jménem zdroje ne (`A117-N27`).
    **Zápisem jsou od 0.3.0 i** (`Z117-Q27 = B`, `A117-N17`): `install`, `ln -s`, `rsync` (zdroj `x/` = obsah adresáře),
    `dd of=` (`dd if=` je čtení), `New-Item` / `ni` (i `-ItemType SymbolicLink|HardLink|Junction`, `-Name`), `mklink`,
    `[IO.File]::Copy|Move|Replace` (cíl; zdroj je čtení) a `WriteAll*` / `AppendAll*` / `Create*` / `OpenWrite`, cíl
    `(Join-Path …)` a `cmd /c copy|move` (obal se rozebere, omezení 1). Cíl, jehož adresář je proměnná nebo výraz a jméno
    chráněné (`Copy-Item x (Join-Path $d settings.json)`), = `ask` (fail-closed).
    ⚠️ **Mez, která zůstává:** skládání příkazů — `ls cfg/* | xargs cp -t .claude`, `find … -exec cp {} .claude/ \;`
    (`A117-N25`; mimo `Z117-Q27`, rozhodla Amber `A117-O11`); cíl celý v proměnné bez chráněného jména (`cp x.json $T`) —
    od 0.4.2 celá třída „cíl jen v proměnné nebo výrazu bez chráněného jména a chráněného adresáře" mlčí i s rekurzí, obsahem
    adresáře, globem zdroje nebo adresářem jako zdrojem (`cp -r cfg/. "$D"`, `cp -r src "$D"`, `mv x.md "$D"`,
    `Copy-Item cfg\* -Destination $d -Recurse`; `ZSIN-Q1 = B`, třídu rozhodla Amber `AOPT-O39`, GSD TASK-207; ℹ️ do 0.4.2 to
    bylo `deny`, protože hook domyšlená jména pod cílem zkusil i v chráněných adresářích). Viditelné (kdekoli v cíli, i před `/.`) `hooks`, `config` nebo
    `.claude` v cíli v jakékoli velikosti písmen (`"$D/hooks"`, `"$D/Config"`), chráněné jméno v cíli nebo složené se jménem
    zdroje (`"$D/settings.json"`, `cp settings.json "$D/"`, `cp -r hooks "$D"`) a zástupný znak v cíli (`"$D/settings.js*"`)
    jsou dál `deny` a zpráva u domyšlené cesty říká, že je to odhad hooku;
    `[IO.File]::…($p, …)` s cestou jen v proměnné.
    ⚠️ **Meze 0.3.0 k opravě ve verzi 0.4.3** (`Z117-Q29 = A`, Tom 2026-10-09; review `2026-10-09-review-amber-117-delta-05.md`;
    GSD TASK-161; ℹ️ do 0.3.1 tu stálo „0.3.1", pak „0.3.2", do 0.4.1 „0.4.1", do 0.4.2 „0.4.2" (GSD TASK-207) — vývojovou verzi 0.3.1, vydanou jako 0.4.0 (`A179-O19`), převzala oprava
    kontejneru, omezení 11, GSD TASK-179):
    odkaz nebo junction vytvořený **na místě** chráněného adresáře, kopie metodou souborového objektu a složená cesta
    (`Join-Path`) u jiných zápisových příkazů než rodiny kopie (`A117-N32`); zápis chráněného souboru stahovacím,
    rozbalovacím nebo verzovacím příkazem, shell, který čte příkazy ze vstupu, další obalové programy, alias gitu, který
    spouští shell, a nepřímý zápis přes dříve založený odkaz (`A117-N33`); skládání příkazů výše (`A117-N25`) a pevný
    seznam sondovaných jmen (`A117-N27`).
26. **Cíl enginu kontejneru hook nezná — destruktivní DB příkaz v kontejneru je proto `deny` vždy** (0.4.0, GSD
    TASK-179, `AOPT-O26` + `ZOPT-Q102`). CLI kontejneru lze namířit na jiný stroj volbou (`docker -H|--host|-c|--context|--config`,
    `podman -c|--connection|--url|-r|--remote|--identity`) nebo proměnnou prostředí (`DOCKER_HOST`, `DOCKER_CONTEXT`,
    `DOCKER_CONFIG`, `CONTAINER_HOST`, `CONTAINER_CONNECTION`, `CONTAINER_SSHKEY`, `CONTAINERS_CONF`). Jméno spojení
    (`--connection gsd-root`) ani kontext neříká, jestli jde o místní VM, nebo cizí server, takže hostitel se bere — jako
    všude v pluginu — **z vnitřního příkazu**; `psql` bez `-h` uvnitř kontejneru na vzdáleném enginu je „místní". Protože
    se v kontejneru `allow` z `gate.dbDestroyLocal` nikdy nepoužije, končí i tak **`deny`** — i u testovací DB a i
    s přijatým projektovým přepisem (`@narrow`). Řádky skupiny `O26` v `tests/fixtures/task179-gate.json` to přibíjejí
    (kontrola: tentýž příkaz na hostiteli s přepisem mlčí). Cena: destrukci DB v kontejneru provádí Tom, nebo skript.
    ℹ️ Do této opravy (review Amber A3) tu stálo *„… je pak `ask`, ne `deny` … končí `ask` (s `gate.dbDestroyLocal = deny`
    `deny`), nikdy ticho"* — verdikt vývojové verze před `ZOPT-Q102`.
27. **Slovo Bashe čtou dvě ruční gramatiky; v hlavě příkazu a před ní platí místo gramatiky fail-closed pravidlo** (0.4.0,
    GSD TASK-179, `A179-O9`–`O11`). Hlava příkazu i všechno před ní musí být prosté slovo. Před hlavou může stát hodnota
    přiřazení, cíl přesměrování, slovo a vzor `case` nebo přiřazení za obalem (`env`, `sudo` …). Prosté slovo nemá `$`,
    zpětný apostrof, závorku, escape ani uvozovku uprostřed; prostý je i celý řetězec v apostrofech či uvozovkách.
    Nekvotovaná hlava navíc nesmí mít `*`, `?` ani `[`. Hodnota přiřazení smí nést prostý odkaz na proměnnou (`$NAME`,
    `${NAME}`, `$1`, `$@`, i v uvozovkách; ne operátor `${A:-…}`). Výjimky hlavy bez prefixu: holá proměnná (`$X`, `${X}`,
    `$1`, `$@`, `"$X"` → `opaque:variable`, ticho + audit), začátek bloku, subshellu a aritmetiky, definice funkce
    a komentář. Jinak
    hook vrátí `deny` (`opaque:shellWord`) a hláška jmenuje náhradu: hlavu jako doslovnou cestu, hodnotu jako prosté
    slovo, substituci v argumentu příkazu, nebo výsledek spočítaný samostatným příkazem.
    - **Cena:** `deny` i u běžných tvarů:
      - proměnná nebo substituce v hlavě (`NODE_ENV=test ${HOME}/bin/tool`, `$(which python) x.py`, `"$(pwd)/bin/x"`),
        i uvnitř obalu (`bash -c "$(cat cmd.txt)"`);
      - substituce nebo uvozovka uprostřed v hodnotě přiřazení (`X=$(echo a b) git status`, `X=a"b c" git status`);
      - samostatné přiřazení se substitucí (`n=$(basename "$f" .md)`, `A179-O10`).
    - **Co pravidlo nezavírá:** slova v **argumentech** příkazu čte vlastní smyčka `Split-Arguments`. Ta zná uvozovky,
      escape, `$( … )`, `${ … }` (do první `}`) a zpětné apostrofy, ale ne ANSI-C `$'…'`, uvozovky uvnitř `${ … }`
      a zpětných apostrofů v uvozovkách ani vnořené `${ … }`. Špatně určená hranice slova posune argumenty, takže pravidlo
      nad argumenty může minout cíl (nálezy `/code-review` kol 12–13 CR-AB2 a CR-AC4–AC5 mimo prefix). Změřeno
      2026-10-22: ze 32 sond recenzentů kol 12–13 projdou tichem 4, všechny s `${ … }` v argumentu. **Escape uvnitř
      argumentu** zůstává ve slově, takže pravidla `reset`, `clean`, `stash`, `checkout` a `restore` vynucený tvar
      s escapem nepoznají (`git reset --ha\rd` mlčí; Grace S041-N17, i v 0.4.0); pravidla `branch` a `push` escape čtou samy.
    - **Rozdělený subshell projde tichem — stejně jako v 0.3.0** (`A179-O13`, `A179-O14`). `Split-CommandLine` nepočítá
      hloubku holé `(`, takže `( a; b )` dělí na úlomky `(a` a `b)`. První příkaz nese `(`, poslední `)`, a pravidla nad
      tokeny `(rm` nebo `--hard)` nesednou. **`(cd x && git reset --hard)`** i **`(rm -rf src; ls)`** proto projdou tichem.
      Heuristiky, které úlomky ořezávaly (kola 15–17), byly vráceny, protože každé další kolo `/code-review` v nich našlo
      regresi. Celý subshell v jednom úlomku (`(git reset --hard)`, `( … ) > log`, i se slepeným `(git reset --hard)>/dev/null`)
      se rozebere. Patří sem i **`)` slepená s přesměrováním bez mezery** na posledním příkazu rozděleného subshellu
      (`(cd x && git reset --hard)>/dev/null`, CR-AF2, díra 0.3.0, odloženo `A179-O13`). Oprava je hloubka `( )` ve
      skeneru (CR-AF5) ve verzi 0.4.3 (GSD TASK-190), s vysokou prioritou. Do té doby piš příkazy bez subshellu (`cd x && git status`).
      Starou cestou 0.3.0 jde i celý subshell, jehož konec `Find-CloseParen` nenajde: ANSI-C `$'…'` uvnitř, vnořený
      subshell `((…) )` podobný aritmetice, uvozovky vnořené v `$( … )` (CR-AJ5, CR-AK1, CR-AK2).
    - **Přesměrování celého subshellu se do vnitřního příkazu nepřenáší** (jako v 0.3.0): `(psql) < drop.sql` rozebere
      `psql` bez `< drop.sql`, takže projde tichem bez řádku auditu `sqlFromFile`. Rozhodnutí je stejné jako u
      `psql < drop.sql` (ticho), chybí jen řádek auditu. Oprava s tokenizérem ve verzi 0.4.3.
    - **Oprava:** jeden tokenizér Bashe pro skener, prefix, `Split-Arguments` i obaly ve verzi 0.4.3 (GSD TASK-190; do
      `A179-O19` značeno 0.3.2, do GSD TASK-195 0.4.1, do GSD TASK-207 0.4.2). Kola `/code-review`
      10–13 ukázala, že doplňování gramatiky po konstrukcích nekonverguje.
28. **Příkaz na cizím stroji a mazání větve — co pravidla 0.4.0 vidí a co ne** (GSD TASK-179, `A179-O17`, `A179-O18`,
    `A179-O20`). `ssh` / `plink` s příkazem (pozičním, `-o RemoteCommand=…`, `plink -m soubor`, heredoc, here-string,
    vstup ze souboru `< cmds.sh` i slepený `host<cmds.sh` nebo před příkazem) i s místním příkazem nebo knihovnou ve volbě
    (`-o ProxyCommand|LocalCommand|KnownHostsCommand|PKCS11Provider|SecurityKeyProvider=…`, `-I`, `plink -proxycmd`)
    = `deny`; `ssh host`, `ssh -T`, volby s hodnotou (`-p`, `-O exit`, shluk `-vp 2222`, `-J`, `-o ProxyJump=`)
    a přesměrování výstupu (i PowerShell `*>`) mlčí. `SSH_ASKPASS=<program>` / `SSH_SK_PROVIDER=<knihovna>` před příkazem
    = `deny`. Přesměrování je jen slovo, které v původním textu příkazu stojí mimo uvozovky — `ssh host '2>/dev/null rm
    -rf x'` je příkaz; **cena:** u ssh uvnitř vnořeného shellu (`bash -c "ssh host 2>/dev/null"`) je přesměrování
    v uvozovkách, takže `deny`; tentýž text v uvozovkách i mimo ně kdekoli v příkazu je nejasný a přesměrováním není
    (`ssh a 2>/dev/null; ssh b '2>/dev/null'` = `deny` i pro `a`), stejně tak text, který je jen částí textu v uvozovkách
    (`ssh a 2>/dev/null; bash -c "echo 2>/dev/null"` = `deny` pro `a`); přesměrování slepené s `&` / `&&`
    (`ssh host 2>/dev/null&`) je příkaz (`deny`, 0.3.0 `ask`). **Mez:** proměnná nastavená dřív (`export SSH_ASKPASS=…`,
    `$env:SSH_ASKPASS = …`) ani přiřazení ve vnořeném shellu (`bash -c "env SSH_ASKPASS=… ssh host"`) se nevidí;
    **cena:** slovo `SSH_ASKPASS=…` kdekoli v příkazu, i u jiného příkazu nebo jako text, dá `deny` každému ssh;
    `SSH_SK_PROVIDER=internal` se znakem za hodnotou (`SSH_SK_PROVIDER=internal; ssh host`) vestavěnou hodnotou není
    (`deny`). `plink -load <relace>` s dalším argumentem = `deny` (relace může nést host, argument je pak příkaz; **cena:**
    `plink -load relace host` s relací bez hosta). **Meze:** uložená relace PuTTY může nést i vzdálený příkaz — `plink -load
    relace` bez dalšího argumentu mlčí (registr hook nečte); vstup ze souboru před ssh uvnitř vnořeného shellu
    (`bash -c "< cmds.sh ssh host"`) se nevidí (0.3.0 také). `ssh -F <konfigurace>` a `~/.ssh/config` mohou nést
    `RemoteCommand` nebo `ProxyCommand` — soubor hook nečte, takže `ssh -F ./cfg host` i `ssh alias` s příkazem
    v konfiguraci mlčí (`deny` každého `-F` by zakázal běžnou práci); **roura do ssh bez příkazu** (`cat cmds.sh | ssh
    host`) mlčí — list ssh o rouře nic neví, oprava s tokenizérem 0.4.3 (GSD TASK-190). Mazání větve: od 0.4.1 omezení 29.
    ℹ️ Do 0.4.1 tu stálo *„Mazání větve (`git branch -d|-D`, `--delete` i zkratky `--d…`) = `deny`. **Cena** vzoru z 0.3.0:
    pomlčkové slovo s `d` kdekoli za `git branch`, i jako hodnota volby (`git branch --sort -committerdate`), je `deny` —
    náhrada `--sort=-committerdate`."*
    Zástupná skupina v cestě příkazu (`[…]`, v Bashi `{a,b}`) se u hooku `secrets` rozvine na kandidáty (nástroje nad
    souborem — Read, Edit, Write — nesou doslovnou cestu a nerozvíjí se). Negace `[!x]` a třídy `[[:digit:]]` se v Bashi
    rozvinou nad abecedou jmen souborů (`a–z`, `0–9`, `.`, `_`, `-`; znak mimo ni negace nerozvine); PowerShell negaci
    nezná, `[!v]` je množina `{!, v}`. Co rozvinout nejde (řada
    s krokem, nulami doplněná řada, víc než 64 kandidátů), se posoudí jako nadmnožina (skupina = `*`): míří-li na chráněnou
    cestu nebo sedne na chráněné jméno, `deny`; jinak ticho. **Cena:** nadmnožina sedící na chráněné jméno je `deny`, i když
    stejný vzor s `*` dává jen audit `wildcardName` (`cat docs/[a-z][a-z]*.toml` ~ `secrets.toml`). **Meze:** nadmnožina
    nevidí příponu klíče uvnitř jména — `cat key.p[a-z][a-z]` (676 kandidátů) mlčí stejně jako `cat key.p??` (mez 9);
    třída `[[:alpha:]]` se k pravidlu cesty nedostane (příčina v rozboru tokenu nezjištěna) a mlčí. Převod skupin na regex
    globu = 0.4.3 (GSD TASK-190).
29. **Mazání větve — co pravidlo 0.4.1 povolí a co ne** (GSD TASK-195; Tom `Z179-Q1 = B` 2026-10-25, `ZOPT-Q108 = A`
    2026-10-27). `git branch` se rozebírá po slovech (`Test-GitBranchRule` v `gate.ps1`, ne regex nad textem).
    - **Mlčí + audit `gate:gitBranchDeleteMerged`** (politika `gate.decisions.gitBranchDeleteMerged`, výchozí `audit`,
      přepis smí `deny`): každé slovo za `branch` je z uzavřené množiny `-d`, `--delete` a jeho zkratky `--d` až `--delet`,
      `-q`, `--quiet`, `--` a doslovná jména větví (bez `$`, zpětného apostrofu, závorek, `@`, `*`, `?`, `[`, `]`, `%`, `\`,
      `~`, `^`, `:`, čárky, mezery a bez úvodní pomlčky), a žádné jméno není chráněná větev (`gate.protectedBranches`,
      bez ohledu na velikost písmen, i `refs/heads/…`). Platí i v obalu (`bash -c`, `pwsh -Command`, `env`) a za `git -C`.
    - **Záruka „sloučená" je kontrola gitu, ne hooku:** `git branch -d` odmítne větev nesloučenou do svého upstreamu, a nemá-li
      upstream, do `HEAD`. Hook nevidí, kam je větev sloučená — **nepovoluje „jen větev sloučenou do `main`"**.
    - **`deny` (id `git-branch-delete`):** `-D` kdekoli (i za jménem), `-f` / `--force` a jeho zkratky, spojené přepínače
      (`-df`, `-dq`, …), `-r` / `--remotes` (git s ním maže vynuceně), neznámá volba, hodnotová volba vedle `-d`, `--%`,
      a slovo, které shell teprve rozvine — proměnná, substituce, splat, podvýraz, složené závorky, escape, `%X%`. **Nově
      i bez viditelného `-d`** (`git branch $F x`, escape uvnitř přepínače): takové slovo může být `-D` a hook to neví.
      **Cena:** `git branch -m stary $NOVY` a `git branch $JMENO` (proměnná kdekoli za `branch`) jsou `deny` — náhrada je
      doslovné jméno. Totéž glob, který začíná pomlčkou (`-?`), a escape nebo složené závorky za pomlčkami (posuzuje se
      část slova před prvním `=`; hodnota `--format=…` mlčí). **`-d` bez doslovného jména** (jména ze stdin) a **každý
      `git branch` pod `xargs`** (připojí další jména i přepínač) = `deny`: slova hook nevidí a chráněnou větev by minul —
      náhrada je výčet jmen v příkazu. Přesměrování (`2>$null`) slovem příkazu není — jen
      když v původním příkazu stojí mimo uvozovky a tentýž text není nikde v uvozovkách (jinak se čte jako slovo, fail-closed);
      za `-u` je zbytek slova hodnota. **Mazání s `-c` / `--config-env`** = `deny`
      (`branch.<jméno>.remote` / `.merge` mění, do čeho git sloučenost kontroluje). **Mez:** tentýž klíč z prostředí
      v tomtéž příkazu (`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<n>` před příkazem, za `env` i `$env:…` v PowerShellu) hook
      nevidí a `-d` mlčí; kandidát pro 0.4.3 (`/code-review` CR1-5, Grace S041-N15). **Mez:** rozvinutelná hodnota
      `-c` / `--config-env` (proměnná, substituce) se nečte — alias (`alias.<jméno>`) ani `remote.<jméno>.mirror` /
      `.push` definované takto hook nevidí a pravidla podpříkazu mlčí (doslovné tvary jsou `deny`; i v 0.4.0); oprava
      0.4.3 (Grace S041-N18).
      Chráněná větev = `deny` s id `gitBranchDeleteProtected`.
    - **Před podpříkazem gitu (všechna git pravidla — `branch`, `push`, `reset`, `clean`, `stash`, `checkout`, `restore`;
      Grace S041-N14, Amber `AOPT-O31`, `AOPT-O32`):** globální přepínače se přeskočí podle tabulky gitu 2.50 (`git.html`
      OPTIONS, změřeno na pokusném repu; i `--no-lazy-fetch`, `--no-advice`, `--attr-source` s `=` i s mezerou; velikost
      písmen se rozlišuje). Do 0.4.1 se **první neznámý přepínač bral jako podpříkaz** a každé git pravidlo mlčelo (díra
      už v 0.4.0). Od 0.4.1: **neznámý přepínač před podpříkazem = `deny`** (id `gitUnknownGlobalOption`; git ho sám
      odmítne, cena nulová) a **slovo podpříkazu, které není prostý literál, = `deny`** (id
      `gitExpandableSubcommand`; Grace S041-N16, Amber `AOPT-O33`). Prostý literál je uzavřená množina: písmeno nebo
      číslice, dál písmena, číslice, `.`, `_`, `-` (tak vypadají jména příkazů i aliasů gitu) — ne seznam špatných znaků.
      Proměnná, substituce, escape, složené závorky i glob ve slově podpříkazu (`git bran\ch …`) jsou proto `deny`;
      dřív escape, glob a závorky uvnitř slova mlčely (díra už v 0.4.0). Podpříkaz v uvozovkách (`git "branch" …`)
      shell i hook čtou jako literál, posoudí ho pravidlo podpříkazu. **Cena:** git s proměnnou nebo substitucí na místě
      podpříkazu (`git $SUB …`) je `deny` i s neškodným podpříkazem — náhrada je doslovný podpříkaz. **Cena
      v PowerShellu** (Amber `AOPT-O34`): výraz s víc git příkazy v závorkách (`(git status) + (git log -1)`) je `deny` —
      rozdělení obalovou závorku strhne jen jako jeden pár, poslední slovo v závorce si nese `)` a podpříkaz `status)`
      prostý literál není. Náhrada: příkazy zvlášť (`git status; git log -1`) nebo výsledky do proměnných zvlášť. **Dvě běžné
      ceny** (Grace S041-N19, Amber `AOPT-O35`; obě `deny`, dřív ticho): subshell v Bashi s gitem jako posledním příkazem
      (`(cd x && git status)` — dvojče CR-X8, podpříkaz `status)`; náhrada bez závorek, `cd x && git status`) a přesměrování
      přilepené k holému podpříkazu (`git status>/dev/null`, `git diff>x.patch`, v PowerShellu `git status>$null` už od
      14e678e; náhrada mezera před přesměrováním, `git status >/dev/null`). Totéž zavřelo regresi 0.4.1: `git
      branch>/dev/null -D main` byl do 14e678e ticho (pravidlo bralo `branch>/dev/null` jako podpříkaz), od 0.4.1 je zase
      `deny` jako v 0.4.0. Proměnná jako **hodnota** známého přepínače
      (`git -C $repo status`) mlčí dál; `-v`, `--version`, `-h`, `--help` git čte jako podpříkaz `version` / `help` (mlčí).
    - **Hodnota volby není přepínač:** za `--sort`, `--format`, `--contains`, `--no-contains`, `--merged`, `--no-merged`,
      `--with`, `--without`, `--points-at`, `--set-upstream-to` a `-u` bere git další slovo jako hodnotu i s pomlčkou (změřeno
      git 2.50), takže `git branch --sort -committerdate` od 0.4.1 mlčí. **Cena:** zkratka hodnotové volby (`--so
      -committerdate`) se jako hodnotová nepozná → `deny`; náhrada celé jméno nebo `--sort=…`.
    - **Mez:** `git branch -M`, `-C` a `-f <větev> <commit>` (přepis existující větve) pravidlo nekryje — verdikt beze změny
      (ticho). Glob, který by shell rozvinul na soubor pojmenovaný jako přepínač, se bez viditelného `-d` nevidí, když
      začíná zástupným znakem (`*`, `?`, `[` v prvním znaku slova mlčí kvůli `git branch --list "*x*"` — uvozovky hook
      ve slovech nevidí). `git branch` uvnitř kontejneru (`docker exec … git branch`)
      jde jako dřív cestou kontejneru (ticho).
    - **Vzdálené mazání = `deny`** (id `pushDelete`, i dřívější `git-push-delete` a `pushDeleteRefspec`): `git push --delete`
      / `-d` i zkratky `--de`–`--delet` (`--d` git odmítne jako nejednoznačné), `--prune` a zkratky `--pru`, `--prun`,
      spojené krátké přepínače s `d` (`-qd`, `-ud`), refspec `:x` / `+:x`, `--mirror` i zkratky `--m`–`--mirro`,
      `-c remote.<jméno>.push=…` a `-c remote.<jméno>.mirror` (i `--config-env` s `=` i s mezerou). Slova `git push`
      se čtou dvakrát, doslova a bez escapu (Bash `\`, PowerShell `` ` ``); platí `deny` kteréhokoli čtení. `git push`
      pod `xargs` = `deny` (připojí refspec i přepínač); za `-o` je zbytek slova hodnota. **Mez:**
      konfigurace z prostředí (`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<n>`, `GIT_CONFIG_PARAMETERS`) a z konfiguračního
      souboru repa (i `branch.<jméno>.merge` u `git branch -d`) se nevidí;
      proměnná ve slovech `git push` (`git push $F origin x`) se jako přepínač nečte (mez byla už v 0.4.0; kandidát
      pro 0.4.3, `/code-review` CR1-4).

---

## Konvence zdrojů (proč to tak je)

🔴 **`hooks/scripts/*.ps1` jsou čistě ASCII a bez BOM.** Windows PowerShell 5.1 čte
`.ps1` bez BOM jako ANSI, takže jakýkoli český znak ve zdroji by se rozsypal. Všechny
lidské texty proto žijí v `hooks/config/defaults.json`, který se čte **explicitně jako
UTF-8**. Vedlejší přínos: texty jsou konfigurace, ne kód.

Testy v `tests/*.ps1` naopak **BOM mají** — nesou české řetězce a bez BOM by pod 5.1
měřily vlastní zkomolení místo produktu.

Stdin, stdout i stderr hooků jdou přes vlastní UTF-8 stream (bez BOM); `-NoProfile`
je povinné, protože cokoli, co profil vypíše, rozbije JSON na stdout.

**Fail-closed u brány, fail-open u evidence.** `gate.ps1` a `secrets.ps1` končí při
jakékoli výjimce, prázdném nebo nevalidním vstupu **exit 2** — tedy blokují.
`resume-cost.ps1` a `notify.ps1` naopak končí **exit 0** a mlčí: chyba v evidenci
nesmí zastavit session.

### Proměnné prostředí

| Proměnná | Kde platí | Co dělá |
|---|---|---|
| `SINOGARD_HOOKS_DEBUG=1` | `gate.ps1`, `secrets.ps1` | K hlášce o interní chybě přidá výjimku a místo. Fail-closed to **neoslabuje** — pořád se blokuje, jen se navíc řekne proč. Bez ní zůstane v logu jen „internal error" a příčina nikde. Zapnutá na CI, v produkci vypnutá (mohla by nést cizí text). |
| `SINOGARD_HOOKS_DRYRUN=1` | `notify.ps1`, hlásí `resume-cost.ps1` | Kanály `toast` a `messagebox` **nic nepošlou** a místo toho napíšou na stderr, co by poslaly. Používá to sada — jinak by testy střílely skutečná okna, která po sobě nechávají viset procesy. `stdout` zůstává prázdný, takže tvrzení „kanál nic nevypíše" platí dál. **Je to globální proměnná**, takže kdyby prosákla do produkce, upozornění by tiše přestala chodit — proto ji kanárek při startu session **přizná**. |

`resume-cost.ps1` a `notify.ps1` `SINOGARD_HOOKS_DEBUG` nečtou — jsou fail-open, takže
selhání nikdy nedrží session a nemá co skrývat.

---

## Testy

Bez Pesteru — čistý PowerShell s asserty a nenulovým návratovým kódem.

```powershell
pwsh -NoProfile -File tests/gate.tests.ps1
pwsh -NoProfile -File tests/secrets.tests.ps1
pwsh -NoProfile -File tests/resume-cost.tests.ps1
pwsh -NoProfile -File tests/notify.tests.ps1

# plný výpis místo tichého defaultu
pwsh -NoProfile -File tests/gate.tests.ps1 -Full

# druhý interpret (výchozí je powershell.exe, tedy produkční cesta)
pwsh -NoProfile -File tests/gate.tests.ps1 -Interpreter pwsh
```

Šev je **skript hooku jako celek**: vstupní JSON na stdin → skript → návratový kód
a stdout JSON. Testy spouštějí skutečný proces, ne dot-source — dot-source by ztratil
návratový kód i kódování, tedy přesně to, o čem sada tvrdí.

Verdikt dává **souhrnný řádek** `N passed / N failed / N skipped`, ne návratový kód:
pád uprostřed sady vypadá zvenčí jako červená, a přitom je to „neměřeno".

Od 0.3.0 dostává každý běh hooku v sadě **prázdný projekt** (`CLAUDE_PROJECT_DIR`) a **žádný
audit** (`CLAUDE_PLUGIN_DATA`), pokud si případ obojí neurčí sám. Do 0.2.0 bral hook projekt
z `cwd` šablony, takže na stroji s repem GSD sada měřila jeho skutečný přepis místo výchozího
chování. Případy TASK-117 žijí v `tests/fixtures/task117-{secrets,gate}.json` (řádek nese
`expect`, volitelně přepis, režim a tvrzení o řádku auditu), případy TASK-179 (0.4.0, kontejner, `ZOPT-Q102`, slovo Bashe) ve stejném formátu
v `tests/fixtures/task179-{gate,secrets}.json`.

### Konvence: kontrolní skupina je fixtura, ne věta

🔴 **Každý řádek kontrolní skupiny, na který se odvolává review nebo hlášení, musí
existovat jako případ v sadě.** Věta „`ssh host` zůstává `allow`" napsaná jen do
hlášení je **tvrzení**; případ v `gate.tests.ps1` je doklad, který se přehraje při
každém běhu — a hlavně **při příštím kole**, kde se přesně takové věty rozbíjejí.

Důvod je konkrétní: dvě kola po sobě zavedla oprava regresi (G4 → I1, I1 → K1 + L1)
a v obou případech chyběl v sadě právě ten tvar, o kterém se předtím psalo, že drží.
(Doporučila Ada, přijato 2026-09-07.)

Z toho plyne i tvar sady: u každého nálezu stojí **opravený tvar i jeho protipól** —
tvar, který se změnit **nesmí**. Bez protipólu měří test jen to, že se něco změnilo,
ne že se změnilo to správné.

### Regresní invariant

`tests/fixtures/invariants.json` je **append-only** seznam tvarů s očekáváním; přehrává
ho každá sada, které se týká (`Invoke-InvariantRows`). Roste **generátorem**
(`tests/_generate-invariants.ps1 -WhatIf` pro náhled), ne ruční editací — a generátor
při **sporu** (týž tvar, jiné očekávání) nezapíše nic a skončí nenulově. Řádek odsud
odchází jen s citovaným rozhodnutím.

**`allow` v invariantu znamená, že hook MLČÍ** — prázdný stdout a `exit 0`, tedy platí
normální tok oprávnění Claude Code. Není to `permissionDecision: allow`; ten by tu
vrstvu přeskočil. Plugin žádný allow writer nemá (`_common.ps1` umí od 0.4.0 jen
`Write-DenyDecision`; `Write-AskDecision` zmizel s `ZOPT-Q102`), takže **každý řádek `allow` je tvrzení
o tichu**. Rozdíl drží `Get-Decision` v `tests/_harness.ps1`: uvidí-li
`permissionDecision: allow`, vrátí `DECISION-ALLOW` — a to se nerovná žádnému očekávání
v žádné fixtuře, takže takový hook zčervená na **každém** řádku. (0.1.11, nález Ada N46.
Druhé jméno pro tichu se schválně nezavádí: jeden slovník, rozdíl se čte tady.)

#### Změna očekávání jde jen nástrojem

🔴 **Ruční editace `expect` v `invariants.json` je zakázaná.** Očekávání se mění
výhradně přepínačem `-Prijmout`, který k zápisu vyžaduje **citaci rozhodnutí**:

```powershell
# náhled: co by se změnilo a proč
pwsh -NoProfile -File tests/_generate-invariants.ps1 -Prijmout "T36-N34 (i)" -WhatIf

# zápis: změní expect u sporných řádků a doplní hlavičku `_zmeneno`
pwsh -NoProfile -File tests/_generate-invariants.ps1 -Prijmout "T36-N34 (i)"
```

Bez citace nástroj nezapíše nic a skončí nenulově. Zapisuje **jen ty řádky, na kterých
generátor hlásil spor** (týž tvar, jiné očekávání v sadě), a do hlavičky `_zmeneno`
připojí datum, citaci, směr změny a výčet tvarů. Append-only pravidlo tím zůstává:
řádek nikdy neodchází, jen mění očekávání — a vždy s tím, kdo o tom rozhodl.

🔴 **`-Prijmout` je od 0.2.0 bajtově neutrální** (TASK-106 bod 14): mění přesně řádek
`expect` sporného tvaru a **připisuje** větu do stávajícího literálu `_zmeneno`; nic
jiného se neserializuje. Do 0.1.11 se celá hlavička prohnala přes `ConvertTo-Json`,
který v PS 5.1 escapuje `&` a `'` a pwsh 7 ne — stará část hlavičky tak měnila bajty podle
interpretu, ne podle rozhodnutí. Sada to drží testem nad **kopií** invariantu
(`-InvariantsPath`), s kontrolní skupinou „spor existuje, diff nenulový být musí".

ℹ️ **Čtyři řádky s rozsypaným českým textem** (`rm -rf docs/hl?sen?/z?r?` a spol.,
TASK-106 bod 7, výrok 4 Amber v mandátu Toma) zůstávají — po dávkách D1 a D2 verze 0.2.0
se **přeměřily** a rozhodnutí v nich drží. Datovaná poznámka o původu je v hlavičce
`_ponechano` souboru: *artefakt běhu generátoru, který výstup nečetl jako UTF-8; správné
řádky přibyly v kole 5b. Rozhodnutí v nich sedí — proto zůstávají.*

**Případy bodu 12 žijí v datovém souboru** `tests/fixtures/task106-bod12.json`, ne
v příkazové řádce sady: token `.Key` nebo `id_rsa` v textu testu by spustil secrets hook
nad samotným testem (přesně to potkalo měřicí příkaz fáze 1). Sada řádky přehrává a bere
je i do invariantu.

---

## Licence

MIT — viz [LICENSE](LICENSE).
