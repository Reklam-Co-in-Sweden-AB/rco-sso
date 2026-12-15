# Reklam & Co SSO 0.8.0

Plugin som låter Reklam & Co-personal logga in på kundsajter med Microsoft Entra ID, utan någon nyckel eller hemlighet på sajten. Microsoft signerar inloggningen, `sso.reklamco.se` (CoWeb) skickar den vidare och pluginet kontrollerar Microsofts signatur själv.

Bakgrund, beslut och designspec finns i det interna repot `rco-sso-docs`.

## Vad pluginet gör

| Del | Vad |
|---|---|
| Inloggning | Knappen "Logga in med Reklam & Co" på wp-login.php. Skickar till Microsoft med en nonce som binder ihop sajtens värdnamn och en cookie: `nonce = sha256("rco-sso-v1|" + värdnamn + "|" + sha256(cookie))`, och `state = värdnamn + "." + sha256(cookie)`. Microsoft signerar noncen. Reläet på `sso.reklamco.se` skickar bara vidare till den sajt noncen är bunden till, och sajten godtar bara en nonce bunden till sig själv och sin cookie. En token från en inloggning på en annan sajt kan alltså inte användas här. Cookien har prefixet `__Host-`, så en annan subdomän på en delad domän kan inte plantera den, och starten nekar anrop som kommer från en annan webbplats (`Sec-Fetch-Site`). |
| Kontroll av token | RS256-signatur mot Microsofts publika nycklar (cachade ett dygn), utfärdare, tenant, mottagare, giltighetstid, ålder högst 10 minuter, nonce och att token bara används en gång. |
| Vem släpps in | Inloggningsnamnet (UPN, `preferred_username`) slutar på `@reklamco.se` och token har approllen `wp.admin` eller `wp.editor`. Claimet `email` används inte. Den som har en approll når alla sajter med pluginet, och rollen gäller överallt. Det är avsiktligt. Reläet skickar bara vidare till sajter i CoWebs register, men det är ingen behörighetskontroll: sajten godtar en giltig token även om den inte har gått via reläet. Ska åtkomsten någon gång begränsas per kund måste sajten själv kontrollera en signatur från CoWeb. |
| Konton | Kopplas på Entras `oid`. Kopplade konton räknas alltid som personal, och e-post och lösenord kan inte ändras på dem. Första gången kopplas ett befintligt konto vars e-post är samma som personens UPN, annars skapas ett nytt. Ett konto som redan är kopplat till ett annat `oid` tas aldrig över. |
| Roller | `wp.admin` ger administratör, `wp.editor` ger redaktör. Sätts vid varje inloggning. |
| Första kopplingen | Lösenordet slumpas om och alla öppna sessioner avslutas. |
| Lösenord | Personalkonton kan inte logga in med lösenord eller återställa lösenord. |
| API-åtkomst (MCP) | Applikationslösenord och andra kopplingar utan webbläsarsession gäller bara om kontot har loggat in via SSO de senaste 30 dagarna. |
| Beaver Builder AI | Molnkopplingens token (känns igen på fältet `wp_user_id` eller utfärdaren) godtas bara för konton som är kopplade till SSO och har loggat in de senaste 30 dagarna. Kontrollen ligger i `rest_pre_dispatch`, eftersom Beaver Builder sätter användaren på vägar som går förbi `determine_current_user`. Kundens konton och byråkontot kan inte användas med molnkopplingen. Headern och token läses på samma tillåtande sätt som Beaver Builder gör (kontrollerat mot BB AI 1.1.0), och en token i tre delar som inte går att tolka räknas som Beaver Builders. |
| Applikationslösenord | Personalkonton, alltså konton som är kopplade till SSO eller har en `@reklamco.se`-adress, får bara använda applikationslösenord på sajter som är markerade som utvecklingssajt i CoWebs register (Inställningar → Sajter), eller när `WP_ENVIRONMENT_TYPE` är `local`. Domänen avgör inte (`hemsida.eu` delas av alla Oderlands kunder), och `development`/`staging` räcker inte eftersom konstanten följer med till produktion. Vid lansering byter sajten domän och stängs automatiskt. Utan lista gäller produktionsreglerna. Det gäller även ett delat byråkonto med `@reklamco.se`-adress, och befintliga applikationslösenord på det slutar fungera. Kundens konton påverkas inte. |
| Spärrlista | Inloggning kräver att listan har kunnat hämtas minst en gång. Personer som CoWeb har spärrat (`https://sso.reklamco.se/api/wp-sso/sparrade`) förlorar roll, applikationslösenord och sessioner vid nästa API-anrop, inloggning eller sidvisning, och kan inte logga in. Listan innehåller bara hashar av `oid` och UPN, men de är osaltade och går att räkna fram för den som har en lista över personalens namn. Den cachas i fem minuter. Spärrarna kan bara neka; markeringen av utvecklingssajter öppnar för applikationslösenord. Går den inte att hämta gäller den senast hämtade. Rollen kommer tillbaka vid nästa inloggning när spärren tagits bort. Gäller bara SSO-kopplade konton. |
| Sessioner | Personal loggas ut efter 10 timmar. När pluginet aktiveras avslutas alla sessioner för personalkonton, så att ingen gammal inloggning lever kvar. |
| Uppräkningsskydd | Personalens konton göms från author-arkiv, från sitemappen över författare (WordPress egen och Yoasts) och från REST för utloggade och konton som inte får redigera inlägg. Fel lösenord och "Glömt lösenord" svarar för ett personalkonto som för ett konto som inte finns. Kundens egna konton rörs inte. Svarstiden kan fortfarande skilja ett befintligt konto från ett okänt, som i WordPress i övrigt. |
| Spårning av bakdörrskonton | När ett personalkonto skapar ett konto med adminbehörighet, ger ett konto en roll med adminbehörighet, byter lösenord eller e-post på ett sådant konto eller skapar ett applikationslösenord åt det, antecknas vem och när på det kontot. Det syns i kolumnen "Ändrat av personal" och i vyn "Ändrade av personal" i användarlistan, och hela historiken på kontots profilsida. Ändringar på personalkonton och på det egna kontot antecknas inte. Högst 20 anteckningar per konto. Det stoppar inte en administratör som installerar egen kod, men gör den enkla vägen synlig, se Rutin när någon slutar. |
| Larm om nya adminkonton | Varje nytt adminkonto, och varje konto som får en roll med adminbehörighet, rapporteras till CoWeb (`RCO_SSO_ALERT_URL`), oavsett vem som gjorde det. CoWeb sparar larmet och mejlar CoWebs administratörer. Rapporten säger hur det gick till (adminpanelen, REST, XML-RPC, WP-CLI, schemalagd körning), vem som var inloggad, IP-adress och anropad adress. Varje timme, och högst var tionde minut i adminpanelen, jämförs sajtens adminkonton med de kända, så att även konton som skrivits direkt i databasen larmas. Första gången rapporteras sajtens alla adminkonton. Jämförelsen skickar också ett livstecken, och CoWeb larmar när en sajt inte har hörts av på ett dygn. En rapport som inte går fram sparas och skickas vid nästa jämförelse. SSO-kopplade konton räknas inte, eftersom de bara kan logga in via Microsoft. Rapporterna är inte signerade, så ett larm kan vara falskt: kontrollera sajten innan du agerar. |
| Logga in igen | I WordPress ruta för "logga in igen" i adminpanelen öppnar knappen inloggningen i en ny flik, eftersom Microsoft inte kan visas i en ram. Rutan stängs av WordPress när inloggningen är klar. |
| Uppdateringar | Nya versioner hämtas via CoWeb (`sso.reklamco.se/api/wp-sso/release`), som hämtar releaserna från det här repot med en läsnyckel som bara finns i Vercel. Repot kan därför vara privat. En release installeras bara om den är signerad med byråns signeringsnyckel (Ed25519), så CoWeb behöver inte vara betrott för uppdateringarna. Det som signeras är `rco-sso|<version>|<sha256 av zip>`, så en gammal zip kan inte publiceras som en ny version. Den publika nyckeln står i `RCO_SSO_RELEASE_PUBLIC_KEY`. Saknas den installeras inga uppdateringar alls. Saknar servern PHP-tillägget sodium används WordPress eget bibliotek för kontrollen (från 0.7.2). Till och med 0.7.6 hämtades uppdateringarna direkt från GitHub. |

Kundernas användare påverkas inte. Pluginet skriver aldrig ut något i sidinnehållet, så Beaver Builder och Gutenberg påverkas inte.

Från 0.7.1 står tenant-id och client-id för appregistreringen "Reklam och Co – WordPress" i `rco-sso.php`, så inloggningen är påslagen direkt när pluginet aktiveras. Pluginet stängs av, och lösenordsinloggningen öppnas, om `RCO_SSO_DISABLE` sätts i `wp-config.php`.

## Installation på en sajt

1. Ta en databasbackup.
2. Lägg in sajten i CoWebs register (`coweb.wp_sites`). Värdnamnet ska vara exakt det som står i sajtens `home_url`, med eller utan `www`. En sajt per värdnamn: WordPress ska ligga i värdnamnets rot. En installation i en undermapp (`kund.se/blogg`) tar inte emot inloggningar, eftersom den delar inloggningens cookie med sajten i roten.
3. Se till att sajten har ett nödkonto: ett adminkonto med en adress utanför `@reklamco.se`. Gör det före aktiveringen: när pluginet är aktivt kan konton med `@reklamco.se`-adress inte längre logga in med lösenord.
   - Nödkontot ska vara det konto som WP Toolkit loggar in som. Vilket det är står under Setup på sajtens kort i WP Toolkit. På en sajt som installerats via WP Toolkit är det kontot som skapades vid installationen.
   - Sätt ett långt slumpat lösenord och spara det inte. Vägen in är WP Toolkits inloggningsknapp, som inte behöver lösenordet.
   - Adressen ska vara en där ingen obehörig kan återställa lösenordet: en brevlåda som inte finns, eller en som ni vet vem som läser. En adress på sajtens domän går bra.
   - På en sajt utanför våra servrar finns ingen WP Toolkit. Där läggs lösenordet i byråns lösenordshanterare.
4. Installera pluginet i `wp-content/plugins/rco-sso/` via WP Toolkit och aktivera det. Aktiveringen loggar ut alla konton med `@reklamco.se`-adress, även ditt eget om du är inloggad med ett sådant.
5. Logga in med knappen och kontrollera att rätt roll sätts.
6. Gå igenom sajtens användare. Ta bort gamla delade byråkonton. Går ett konto inte att ta bort än ska det ha en `@reklamco.se`-adress: då kan det varken logga in med lösenord eller använda applikationslösenord. Konton med andra adresser går förbi SSO.
7. Kör testchecklistan nedan.

## Förtroende

Sajten litar på Microsofts signatur, inte på reläet. Reläet på `sso.reklamco.se` (CoWeb) är ändå en betrodd part: ett kapat relä kan skicka anställda som besöker det till en inloggning på valfri sajt och fånga token. Det kan också tömma spärrlistan och markera sajter som utvecklingssajter. Skydda det därefter.

## Releaser

Varje release består av `rco-sso.zip` och `rco-sso.zip.sig`. Sajterna installerar bara en zip vars signatur stämmer mot den publika nyckeln i pluginet.

**Signeringsnyckeln** skapas en gång:

```sh
php scripts/ny-signeringsnyckel.php ~/rco-sso-signering.key
```

Den privata nyckeln skrivs till filen och visas aldrig. Lägg den i byråns lösenordshanterare och radera filen. Den publika nyckeln som skrivs ut förs in i `RCO_SSO_RELEASE_PUBLIC_KEY` i `rco-sso.php`. Den privata nyckeln ger ingen åtkomst till sajterna, men den gör det möjligt att släppa en version som alla sajter installerar. Förvara den därefter.

**En ny release:**

1. Höj versionen i `rco-sso.php` på två ställen: `Version:` och `RCO_SSO_VERSION`.
2. Committa och pusha till `main`.
3. Hämta den privata nyckeln till en fil och kör:

   ```sh
   RCO_SSO_SIGNING_KEY=<fil> scripts/release.sh <version>
   ```

   Skriptet kontrollerar att arbetsmappen är ren och pushad och att versionen stämmer, kör tokentesterna, bygger zip-filen med `git archive` (utan `tests/` och `scripts/`), signerar den, kontrollerar att nyckeln hör ihop med den publika i pluginet och publicerar releasen.
4. Radera nyckelfilen.

Sajterna ser uppdateringen inom sex timmar. CoWeb cachar svaret i tio minuter.

**Repot privat:** från 0.8.0 hämtar sajterna releaserna via CoWeb. Gör repot privat först när alla sajter kör 0.8.0 eller senare, och sätt `WP_SSO_GITHUB_TOKEN` i Vercel innan dess: en fine-grained token med läsrätt till Contents på bara det här repot. Sajter på 0.7.6 eller äldre hämtar direkt från GitHub och slutar få uppdateringar när repot blir privat. De uppdateras för hand via WP Toolkit.

## Rutin när någon slutar

1. Ta bort personens tilldelning i Entra och spärra personen i CoWeb. Kopplade konton förlorar då roll, applikationslösenord och sessioner.
2. Gå igenom sajterna med pluginet. Öppna Användare → "Ändrade av personal" och titta efter personens adress. Vyn syns bara om det finns något att visa.
3. För varje konto som personen har skapat eller ändrat: ta bort det om det inte behövs, annars byt lösenord och kontrollera e-postadressen och applikationslösenorden.
4. Kontrollera också att nödkontot har en adress utanför `@reklamco.se` och att ingen har lagt till ett applikationslösenord på det.

## Nödläge

- **Entra eller CoWeb ligger nere:** logga in med WP Toolkits inloggningsknapp. Den loggar in som nödkontot och går inte via Microsoft (provat med pluginet aktivt 24 november 2026). På en sajt utanför våra servrar: logga in med nödkontots lösenord.
- **Pluginet krånglar:** `define( 'RCO_SSO_DISABLE', true );` i `wp-config.php` stänger av allt och öppnar lösenordsinloggningen igen. Ta bort raden när felet är löst.

## Test

Tokenkontrollen och uppdaterarens signaturkontroll testas utan WordPress:

```sh
php tests/test-token.php
php tests/test-updater.php
```

Hela inloggningen testas mot en lokal WordPress (`tests/test-e2e.php`, 179 tester). Testet ställer i ordning sitt utgångsläge själv och kan köras flera gånger mot samma installation. En egen testnyckel läggs i transienten för Microsofts nycklar, så inget går mot Microsoft eller CoWeb. Uppsättning:

1. Ladda ner WordPress, WP-CLI och pluginet SQLite Database Integration, och lägg `db.copy` från pluginet som `wp-content/db.php`.
2. Länka in pluginet: `ln -s <rco-sso> wp-content/plugins/rco-sso`.
3. `wp config create` med `RCO_SSO_TENANT_ID` = `11111111-2222-3333-4444-555555555555`, `RCO_SSO_CLIENT_ID` = `aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee` och `WP_ENVIRONMENT_TYPE` = `local`.
4. `wp core install --url=http://127.0.0.1:8099 --admin_user=kundadmin --admin_password=kundpass123 …`, `wp plugin activate rco-sso` och `wp user create byran byran@reklamco.se --role=administrator`.
5. Kopiera `tests/fixtures/bb-ai-simulator.php` till `wp-content/mu-plugins/`. Den gör det Beaver Builder AI gör med sina token och får aldrig ligga på en riktig sajt.
6. Spärrlistan serveras lokalt: `wp config set RCO_SSO_BLOCKLIST_URL 'http://127.0.0.1:8098/sparrade.json' --type=constant` och `php -S 127.0.0.1:8098 -t <tom mapp>`. Testet skriver listan i mappen. Larmen ska inte gå till det riktiga CoWeb: `wp config set RCO_SSO_ALERT_URL 'http://127.0.0.1:8098/larm' --type=constant`. Testet kontrollerar det.
7. Uppdateraren testas mot en låtsas-GitHub i samma mapp: skapa en testnyckel med `php scripts/ny-signeringsnyckel.php <testnyckel>` och sätt `RCO_SSO_RELEASE_PUBLIC_KEY` till den publika, `RCO_SSO_UPDATE_API` till `http://127.0.0.1:8098/release.json` och `RCO_SSO_UPDATE_DOWNLOAD_PREFIX` till `http://127.0.0.1:8098/dl/` i `wp-config.php`.
8. `php -S 127.0.0.1:8099 -t <wordpress>` och sedan `BLOCKLIST_DIR=<tom mapp> UPDATE_KEY=<testnyckel> php tests/test-e2e.php <wordpress>`.

Senast körd 2026-12-09 mot WordPress 7.2 och PHP 8.5: alla 179 gick igenom. Med `RAPPORT_FIL=<fil>` sparar testet larmrapporterna, så att de kan kontrolleras mot `tolkaRapport()` i CoWeb.

### Testchecklista på testsajten

- [ ] Inloggning i ett privat fönster: rätt roll sätts och man hamnar på rätt sida.
- [ ] Befintligt personalkonto kopplas ihop och inget dubbelkonto skapas. Gamla sessioner loggas ut.
- [ ] Andra inloggningen hittar kontot via `oid` även om e-postadressen ändrats.
- [ ] Rollbyte i Entra slår igenom vid nästa inloggning.
- [ ] Person utan tilldelning nekas hos Microsoft. Sajt som inte finns i registret nekas i CoWeb.
- [ ] Samma token postad två gånger nekas andra gången.
- [ ] Inloggning som tar mer än tio minuter ger meddelandet om att försöka igen.
- [ ] Personalkonto med korrekt lösenord på wp-login.php nekas.
- [ ] "Glömt lösenord" fungerar inte för personalkonto, inte heller i WooCommerce.
- [ ] Kundens redaktör loggar in med lösenord som vanligt. Nödkontot fungerar.
- [ ] MCP (Beaver Builder AI): revisionen står på det personliga kontot.
- [ ] Rutan "logga in igen": låt sessionen gå ut med en sida öppen i adminpanelen, logga in via knappen i den nya fliken och kontrollera att rutan stängs.
- [ ] Spårningen: skapa ett adminkonto som personal och kontrollera att det syns under "Ändrade av personal".
- [ ] Larmet: mejlet "Bevakning av adminkonton startad" kommer från CoWeb efter uppdateringen, och ett nytt adminkonto ger ett mejl. Sajten ska få en tid under "Senaste rapport" i `coweb.wp_sites.last_report_at`.
- [ ] Uppdateringen: efter 0.8.0 visar sajten nästa version via CoWeb, även när repot är privat.
- [ ] 30-dagarsregeln: sätt `rco_sso_last_login` och `rco_sso_linked` 31 dagar bakåt och kontrollera att MCP nekas och fungerar igen efter en SSO-inloggning.
- [ ] Safari, Firefox med strikt spårningsskydd, Chrome och mobil.

## Kvar till v1.0

- Prova rutan "logga in igen" i en riktig webbläsare mot Microsoft (se testchecklistan). Koden följer WordPress eget sätt att öppna inloggningen i en ny flik, men det går inte att prova lokalt.
- Gå igenom testchecklistan i Safari, Firefox med strikt spårningsskydd, Chrome och mobil.
