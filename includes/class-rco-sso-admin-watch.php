<?php
/**
 * Larm om nya adminkonton.
 *
 * Adminkonton har tidigare dykt upp på sajter, troligen genom ett plugin med
 * en säkerhetslucka. Pluginet bevakar därför alla nya adminkonton, oavsett
 * vem som skapar dem, och rapporterar till CoWeb (RCO_SSO_ALERT_URL). CoWeb
 * sparar larmen och mejlar byråns administratörer.
 *
 * Två vägar:
 * - Händelser: när WordPress skapar ett konto med adminbehörighet eller ger
 *   ett konto en sådan roll (anropas från RCO_SSO_Audit). Rapporten säger hur
 *   det gick till: adminpanelen, REST, XML-RPC och så vidare, vem som var
 *   inloggad, IP-adress och anropad adress.
 * - Jämförelse: varje timme och högst var tionde minut i adminpanelen jämförs
 *   sajtens adminkonton med listan över kända. Ett konto som har dykt upp utan
 *   att någon händelse setts har skrivits direkt i databasen, eller skapats
 *   medan pluginet var avstängt.
 *
 * Första jämförelsen rapporterar sajtens adminkonton, som utgångsläge.
 * Jämförelsen skickar också ett livstecken, så att CoWeb kan larma när en
 * sajt tystnar. Det är det som fångar den som stänger av pluginet.
 *
 * En rapport som inte går fram sparas och skickas vid nästa jämförelse.
 *
 * Konton som är kopplade till SSO räknas inte: de kan bara logga in via
 * Microsoft. Ett okopplat konto med @reklamco.se-adress räknas.
 *
 * @package RCO_SSO
 */

defined( 'ABSPATH' ) || exit;

/**
 * Bevakning av adminkonton.
 */
class RCO_SSO_Admin_Watch {

	const OPTION    = 'rco_sso_known_admins';
	const QUEUE     = 'rco_sso_alert_queue';
	const CRON      = 'rco_sso_admin_inventory';
	const THROTTLE  = 'rco_sso_admin_inventory_ran';
	const HEARTBEAT = 'rco_sso_heartbeat_sent';

	// Så många rapporter som sparas när CoWeb inte svarar. De äldsta försvinner först.
	const MAX_QUEUE = 20;

	/**
	 * Konton med händelser i det här anropet. Skickas i en rapport när
	 * anropet är klart, så att många nya konton på en gång blir en rapport.
	 *
	 * @var array[]
	 */
	private static $pending = array();

	/**
	 * Koppla in hookarna.
	 */
	public static function init() {
		add_action( self::CRON, array( __CLASS__, 'check' ) );
		add_action( 'init', array( __CLASS__, 'schedule' ) );
		add_action( 'admin_init', array( __CLASS__, 'maybe_check' ) );
		add_action( 'shutdown', array( __CLASS__, 'flush' ) );
	}

	/**
	 * Schemalägg jämförelsen varje timme.
	 */
	public static function schedule() {
		if ( ! wp_next_scheduled( self::CRON ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', self::CRON );
		}
	}

	/**
	 * Ta bort schemaläggningen. Körs när pluginet avaktiveras.
	 */
	public static function unschedule() {
		wp_clear_scheduled_hook( self::CRON );
	}

	/**
	 * Jämför i adminpanelen, högst var tionde minut. WordPress schemalagda
	 * körningar beror på trafik, så det här är ett komplement.
	 */
	public static function maybe_check() {
		if ( get_transient( self::THROTTLE ) ) {
			return;
		}
		set_transient( self::THROTTLE, 1, 10 * MINUTE_IN_SECONDS );
		self::check();
	}

	/**
	 * Ett konto har skapats med adminbehörighet eller fått en sådan roll.
	 *
	 * @param int    $user_id Kontots id.
	 * @param string $what    created eller role.
	 * @param string $detail  Rollen, för role.
	 */
	public static function event( $user_id, $what, $detail = '' ) {
		// Pluginets egen inloggning skapar och uppdaterar personalkonton.
		if ( doing_action( 'login_form_rco_sso_callback' ) ) {
			return;
		}
		$user = get_userdata( (int) $user_id );
		if ( ! $user || self::is_sso_linked( $user->ID ) ) {
			return;
		}

		$account          = self::account( $user );
		$account['event'] = 'created' === $what ? 'created' : 'role';
		if ( 'role' === $account['event'] ) {
			$account['role'] = self::cut( RCO_SSO_Audit::role_name( $detail ), 100 );
		}
		self::$pending[] = $account;
		self::remember( $user );
	}

	/**
	 * Rapportera händelserna i det här anropet.
	 */
	public static function flush() {
		if ( ! self::$pending ) {
			return;
		}
		$accounts      = array_slice( self::$pending, 0, 50 );
		self::$pending = array();
		self::report( 'handelse', $accounts, self::context() );
	}

	/**
	 * Jämför sajtens adminkonton med de kända, skicka sparade rapporter och
	 * livstecknet.
	 */
	public static function check() {
		self::send_queue();

		$current = self::admins();
		$known   = get_option( self::OPTION, null );

		if ( ! is_array( $known ) ) {
			update_option( self::OPTION, $current, false );
			self::report( 'start', self::accounts( array_keys( $current ) ) );
			return;
		}

		$new = array_diff_key( $current, $known );
		if ( $new ) {
			self::report( 'dok_upp', self::accounts( array_keys( $new ) ) );
		}
		if ( $current !== $known ) {
			update_option( self::OPTION, $current, false );
		}

		// Livstecken högst var 50:e minut. Varje rapport som går fram räknas.
		if ( ! get_transient( self::HEARTBEAT ) ) {
			self::report( 'livstecken' );
		}
	}

	/**
	 * Skicka en rapport till CoWeb. Går den inte fram sparas den, utom
	 * livstecken.
	 *
	 * @param string     $type     livstecken, start, handelse eller dok_upp.
	 * @param array[]    $accounts Konton.
	 * @param array|null $context  Hur ändringen gjordes.
	 */
	private static function report( $type, $accounts = array(), $context = null ) {
		$report = array(
			'version'        => 1,
			'host'           => RCO_SSO_Login::own_host(),
			'plugin_version' => RCO_SSO_VERSION,
			'type'           => $type,
			'accounts'       => array_values( $accounts ),
		);
		if ( $context ) {
			$report['context'] = $context;
		}
		if ( 'livstecken' !== $type ) {
			error_log( 'rco-sso: larm (' . $type . ') om ' . count( $accounts ) . ' adminkonton' ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		}

		if ( self::post( $report ) ) {
			set_transient( self::HEARTBEAT, 1, 50 * MINUTE_IN_SECONDS );
			return;
		}
		if ( 'livstecken' !== $type ) {
			$queue   = get_option( self::QUEUE, array() );
			$queue   = is_array( $queue ) ? $queue : array();
			$queue[] = $report;
			update_option( self::QUEUE, array_slice( $queue, -self::MAX_QUEUE ), false );
		}
	}

	/**
	 * Skicka rapporter som inte gick fram tidigare.
	 */
	private static function send_queue() {
		$queue = get_option( self::QUEUE, array() );
		if ( ! is_array( $queue ) || ! $queue ) {
			return;
		}
		$left = array();
		foreach ( $queue as $report ) {
			if ( ! self::post( $report ) ) {
				$left[] = $report;
			}
		}
		if ( $left ) {
			update_option( self::QUEUE, $left, false );
		} else {
			delete_option( self::QUEUE );
		}
	}

	/**
	 * Skicka till CoWeb. Sant om CoWeb tog emot rapporten. En rapport som
	 * CoWeb avvisar (4xx) skickas inte igen: den blir inte bättre av det.
	 *
	 * @param array $report Rapporten.
	 * @return bool
	 */
	private static function post( $report ) {
		$response = wp_remote_post(
			RCO_SSO_ALERT_URL,
			array(
				'timeout' => 5,
				'headers' => array( 'Content-Type' => 'application/json' ),
				'body'    => wp_json_encode( $report ),
			)
		);
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code >= 200 && $code < 300 ) {
			return true;
		}
		error_log( 'rco-sso: kunde inte rapportera till CoWeb (' . ( is_wp_error( $response ) ? $response->get_error_message() : $code ) . ')' ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		return $code >= 400 && $code < 500;
	}

	/**
	 * Sajtens adminkonton, utom SSO-kopplade: id => användarnamn.
	 *
	 * @return array<int,string>
	 */
	private static function admins() {
		$users  = get_users(
			array(
				'capability__in' => RCO_SSO_Audit::PRIVILEGED_CAPS,
				'fields'         => array( 'ID', 'user_login' ),
				'orderby'        => 'ID',
			)
		);
		$admins = array();
		foreach ( $users as $user ) {
			if ( ! self::is_sso_linked( $user->ID ) ) {
				$admins[ (int) $user->ID ] = (string) $user->user_login;
			}
		}
		return $admins;
	}

	/**
	 * Lägg till kontot bland de kända, så att jämförelsen inte larmar igen.
	 *
	 * @param WP_User $user Kontot.
	 */
	private static function remember( $user ) {
		$known = get_option( self::OPTION, null );
		if ( is_array( $known ) && ! isset( $known[ $user->ID ] ) ) {
			$known[ $user->ID ] = $user->user_login;
			ksort( $known );
			update_option( self::OPTION, $known, false );
		}
	}

	/**
	 * Är kontot kopplat till SSO?
	 *
	 * @param int $user_id Kontots id.
	 * @return bool
	 */
	private static function is_sso_linked( $user_id ) {
		return '' !== (string) get_user_meta( (int) $user_id, 'rco_sso_oid', true );
	}

	/**
	 * Konton för en rapport, högst 50.
	 *
	 * @param int[] $ids Kontonas id.
	 * @return array[]
	 */
	private static function accounts( $ids ) {
		$accounts = array();
		foreach ( array_slice( $ids, 0, 50 ) as $id ) {
			$user = get_userdata( $id );
			if ( $user ) {
				$accounts[] = self::account( $user );
			}
		}
		return $accounts;
	}

	/**
	 * Kontots uppgifter för rapporten. Fälten kortas till det CoWeb godtar.
	 *
	 * @param WP_User $user Kontot.
	 * @return array
	 */
	private static function account( $user ) {
		$roles = array();
		foreach ( array_slice( array_values( (array) $user->roles ), 0, 20 ) as $role ) {
			$roles[] = self::cut( RCO_SSO_Audit::role_name( $role ), 100 );
		}
		return array(
			'id'         => (int) $user->ID,
			'login'      => self::cut( $user->user_login, 200 ),
			'email'      => self::cut( $user->user_email, 200 ),
			'roles'      => $roles,
			'registered' => self::cut( $user->user_registered, 40 ),
		);
	}

	/**
	 * Hur ändringen gjordes: kanal, inloggad användare, IP-adress och adress.
	 *
	 * @return array
	 */
	private static function context() {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			$via = 'WP-CLI';
		} elseif ( wp_doing_cron() ) {
			$via = 'schemalagd körning (WP-Cron)';
		} elseif ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			$via = 'REST API';
		} elseif ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			$via = 'XML-RPC';
		} elseif ( wp_doing_ajax() ) {
			$via = 'AJAX (admin-ajax.php)';
		} elseif ( is_admin() ) {
			$via = 'adminpanelen';
		} else {
			$via = 'annat anrop';
		}

		$actor = wp_get_current_user();
		$who   = $actor->exists()
			? sprintf( '%s (%s, id %d)', $actor->user_login, $actor->user_email, $actor->ID )
			: 'ingen inloggad användare';

		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : '-';
		$uri    = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

		return array(
			'via'     => $via,
			'actor'   => self::cut( $who, 300 ),
			'ip'      => self::cut( isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '-', 100 ),
			'request' => self::cut( $method . ' ' . ( '' === $uri ? '-' : $uri ), 400 ),
			'time'    => self::cut( wp_date( 'Y-m-d H:i:s T' ), 60 ),
		);
	}

	/**
	 * Korta en text till högst $max tecken.
	 *
	 * @param string $text Text.
	 * @param int    $max  Högsta längd.
	 * @return string
	 */
	private static function cut( $text, $max ) {
		$text = (string) $text;
		return function_exists( 'mb_substr' ) ? mb_substr( $text, 0, $max ) : substr( $text, 0, $max );
	}
}
