# rco-sso

Plugin för inloggning med Microsoft Entra ID på kundsajter. Se README för funktion, releaser och test.

## Lärdomar

- **WordPress kör `add_user_role` före `set_user_role` inuti `WP_User::set_role()`.** En kontroll med `doing_action( 'set_user_role' )` i `add_user_role` fångar därför ingenting. Lyssna bara på `add_user_role`; när den körs från `set_role()` är de gamla rollerna redan borttagna från `$user->roles`. (Spårningen gav dubbla anteckningar, 9 december 2026.)
- **Helhetstestet kör i en annan process än servern.** Efter ett HTTP-anrop som ändrar ett konto måste testet köra `wp_cache_flush()` innan det läser kontot, annars läser det sin egen gamla cache.
- **Helhetstestet ska inte bero på en tidigare körning.** Inloggning kräver att spärrlistan har hämtats minst en gång, så testet ställer i ordning sitt utgångsläge i avsnitt 0. Lägg till där när ett nytt test kräver ett visst läge.
- **Testsajten får aldrig anropa riktiga CoWeb.** Pluginets standardadresser pekar på `sso.reklamco.se`, och testsajtens egna anrop (adminpanelen, schemalagda körningar) går dit om inte `RCO_SSO_ALERT_URL` och de andra adresserna sätts i testsajtens `wp-config.php`. Avsnitt 20 kontrollerar larmadressen.
