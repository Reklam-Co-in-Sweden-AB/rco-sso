<?php
/**
 * Plugin Name: Reklam & Co SSO
 * Description: Inloggning med Microsoft Entra ID för Reklam & Co-personal, utan nycklar på sajten. Microsoft signerar, sso.reklamco.se skickar vidare och pluginet kontrollerar.
 * Version: 0.7.6
 * Requires PHP: 7.4
 * Author: Reklam & Co
 * Update URI: https://github.com/Reklam-Co-in-Sweden-AB/rco-sso
 * Text Domain: rco-sso
 *
 * Installeras som vanligt plugin i wp-content/plugins/rco-sso/.
 * Ingen konfiguration behövs på sajten. Sajten läggs in i registret i CoWeb.
 * Nödbrytare i wp-config.php: define( 'RCO_SSO_DISABLE', true );
 *
 * Designspec och beslut: internt repo rco-sso-docs.
 *
 * @package RCO_SSO
 */

defined( 'ABSPATH' ) || exit;

/*
 * Appregistreringen "Reklam och Co – WordPress" i Entra (Entra tillåter inte
 * "&" i namnet). Inget av värdena är hemligt. Sajten kontrollerar Microsofts
 * signatur, så det finns ingen client secret.
 *
 * Är något av värdena nollor är pluginet avstängt och lösenordsinloggningen
 * öppen.
 */
// Kan sättas i wp-config.php för test. Den som kan ändra wp-config.php äger
// redan sajten, så det öppnar inget nytt.
defined( 'RCO_SSO_TENANT_ID' ) || define( 'RCO_SSO_TENANT_ID', '6908d35c-837f-41b4-bea2-ea331ab27dc7' );
defined( 'RCO_SSO_CLIENT_ID' ) || define( 'RCO_SSO_CLIENT_ID', '248d29cd-2d3a-40a4-a8a4-a0334bf89f60' );

/**
 * Inloggningstjänsten i CoWeb som tar emot svaret från Microsoft.
 */
defined( 'RCO_SSO_RELAY_URL' ) || define( 'RCO_SSO_RELAY_URL', 'https://sso.reklamco.se/api/wp-sso/callback' );

/**
 * Spärrlistan i CoWeb. Bara hashar, och den kan bara neka.
 */
defined( 'RCO_SSO_BLOCKLIST_URL' ) || define( 'RCO_SSO_BLOCKLIST_URL', 'https://sso.reklamco.se/api/wp-sso/sparrade' );

/**
 * Larmen om nya adminkonton och sajtens livstecken går till CoWeb, som
 * sparar dem och mejlar byråns administratörer.
 */
defined( 'RCO_SSO_ALERT_URL' ) || define( 'RCO_SSO_ALERT_URL', 'https://sso.reklamco.se/api/wp-sso/larm' );

/**
 * Version och fil, för uppdateraren.
 */
const RCO_SSO_VERSION = '0.7.6';
const RCO_SSO_FILE    = __FILE__;

/*
 * Uppdateringar via CoWeb, som hämtar releaserna från det privata GitHub-repot.
 * Den publika nyckeln verifierar att en release är signerad med byråns privata
 * signeringsnyckel, så CoWeb behöver inte vara betrott för uppdateringarna.
 * Tom nyckel = inga uppdateringar alls. Adresserna kan bara ändras för test.
 */
defined( 'RCO_SSO_RELEASE_PUBLIC_KEY' ) || define( 'RCO_SSO_RELEASE_PUBLIC_KEY', 'Sb33fWM/XSRcNV3eUSr/5PbVtwjftXpE90XYoyRolQ8=' );
defined( 'RCO_SSO_UPDATE_API' ) || define( 'RCO_SSO_UPDATE_API', 'https://sso.reklamco.se/api/wp-sso/release' );
defined( 'RCO_SSO_UPDATE_DOWNLOAD_PREFIX' ) || define( 'RCO_SSO_UPDATE_DOWNLOAD_PREFIX', 'https://sso.reklamco.se/api/wp-sso/release/' );

/**
 * Domänen som räknas som personal. Konton med den här domänen måste logga in via SSO.
 */
const RCO_SSO_DOMAIN = 'reklamco.se';

/**
 * Hur länge en SSO-inloggning gäller (timmar). Kort tid gör att den som
 * stängs av i Entra snabbt tappar åtkomst även till öppna sessioner.
 */
const RCO_SSO_SESSION_HOURS = 10;

/**
 * Hur många dagar efter senaste SSO-inloggningen som kontots API-åtkomst
 * gäller (applikationslösenord, MCP-kopplingar och liknande).
 */
const RCO_SSO_API_MAX_DAYS = 30;

/**
 * Är SSO i gång? Kräver riktiga GUID och att nödbrytaren inte är på.
 *
 * @return bool
 */
function rco_sso_is_configured() {
	if ( defined( 'RCO_SSO_DISABLE' ) && RCO_SSO_DISABLE ) {
		return false;
	}

	$guid = '/^(?!0{8}-0{4}-0{4}-0{4}-0{12}$)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i';

	return (bool) preg_match( $guid, RCO_SSO_TENANT_ID )
		&& (bool) preg_match( $guid, RCO_SSO_CLIENT_ID )
		&& 0 === strpos( RCO_SSO_RELAY_URL, 'https://' );
}

/**
 * Är e-postadressen en personaladress?
 *
 * @param string $email E-postadress.
 * @return bool
 */
function rco_sso_is_staff_email( $email ) {
	$suffix = '@' . RCO_SSO_DOMAIN;
	$email  = strtolower( trim( (string) $email ) );

	return strlen( $email ) > strlen( $suffix ) && substr( $email, -strlen( $suffix ) ) === $suffix;
}

/**
 * Är användaren ett personalkonto?
 *
 * Ett konto som någon gång kopplats till SSO räknas alltid som personal, även
 * om e-postadressen skulle ändras. Annars kunde personal byta till en privat
 * adress och sätta ett eget lösenord.
 *
 * @param WP_User|int $user Användare eller användar-id.
 * @return bool
 */
function rco_sso_is_staff_user( $user ) {
	if ( ! $user instanceof WP_User ) {
		$user = get_userdata( (int) $user );
	}

	return $user instanceof WP_User
		&& ( rco_sso_is_staff_email( $user->user_email ) || '' !== (string) get_user_meta( $user->ID, 'rco_sso_oid', true ) );
}

require_once __DIR__ . '/includes/class-rco-sso-token.php';
require_once __DIR__ . '/includes/class-rco-sso-accounts.php';
require_once __DIR__ . '/includes/class-rco-sso-blocklist.php';
require_once __DIR__ . '/includes/class-rco-sso-login.php';
require_once __DIR__ . '/includes/rules.php';
require_once __DIR__ . '/includes/class-rco-sso-audit.php';
require_once __DIR__ . '/includes/class-rco-sso-admin-watch.php';
require_once __DIR__ . '/includes/class-rco-sso-updater.php';

register_activation_hook( __FILE__, 'rco_sso_activate' );
register_deactivation_hook( __FILE__, array( 'RCO_SSO_Admin_Watch', 'unschedule' ) );

/**
 * Vid aktivering: avsluta alla inloggade sessioner för personalkonton.
 *
 * En session som fanns före aktiveringen lever annars kvar i upp till 14
 * dagar, utan sessionsgränsen på RCO_SSO_SESSION_HOURS. Ett okopplat
 * personalkonto kunde under den tiden byta e-postadress och sätta ett eget
 * lösenord, och på så sätt gå förbi SSO. Efter aktiveringen loggar personalen
 * in med knappen. Kundens konton rörs inte.
 */
function rco_sso_activate() {
	if ( ! rco_sso_is_configured() ) {
		return;
	}
	foreach ( rco_sso_staff_user_ids() as $user_id ) {
		WP_Session_Tokens::get_instance( $user_id )->destroy_all();
	}
}

// Uppdateringar fungerar även innan SSO är konfigurerat.
RCO_SSO_Updater::init();

if ( rco_sso_is_configured() ) {
	RCO_SSO_Login::init();
	RCO_SSO_Audit::init();
	RCO_SSO_Admin_Watch::init();
}
