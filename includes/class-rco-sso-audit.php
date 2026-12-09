<?php
/**
 * Spårning av bakdörrskonton.
 *
 * En anställd med adminroll kan skapa ett vanligt adminkonto med eget
 * lösenord, eller ta över ett befintligt, och det kontot överlever spärrlistan.
 * Det går inte att förhindra helt: en administratör kan alltid installera ett
 * plugin eller ändra kod. Pluginet antecknar därför den enkla vägen, så att
 * den syns när någon slutar och sajternas adminkonton gås igenom.
 *
 * Antecknas när ett personalkonto, på ett annat konto än sitt eget och som
 * inte självt är ett personalkonto:
 * - skapar ett konto med adminbehörighet,
 * - ger ett konto en roll med adminbehörighet,
 * - byter lösenord eller e-post på ett konto med adminbehörighet,
 * - skapar ett applikationslösenord åt ett konto med adminbehörighet.
 *
 * Anteckningarna ligger i usermeta rco_sso_staff_changes på det ändrade
 * kontot och visas i användarlistan och på kontots profilsida. Den som har
 * adminroll kan ta bort dem med egen kod, precis som allt annat.
 *
 * @package RCO_SSO
 */

defined( 'ABSPATH' ) || exit;

/**
 * Antecknar personalens ändringar på konton med adminbehörighet.
 */
class RCO_SSO_Audit {

	const META = 'rco_sso_staff_changes';

	// Så många anteckningar sparas per konto. De äldsta försvinner först.
	const MAX_ENTRIES = 20;

	// Behörigheter som räknas som adminbehörighet. Avgörs av behörigheterna,
	// inte rollens namn, så att egna roller med samma rättigheter också räknas.
	const PRIVILEGED_CAPS = array( 'manage_options', 'edit_users', 'promote_users' );

	/**
	 * Skapas ett konto i det här anropet? Då antecknas rollen som en del av
	 * skapandet i stället för som en egen ändring.
	 *
	 * @var bool
	 */
	private static $creating = false;

	/**
	 * Koppla in hookarna.
	 */
	public static function init() {
		add_filter( 'wp_pre_insert_user_data', array( __CLASS__, 'before_insert' ), 10, 2 );
		add_action( 'user_register', array( __CLASS__, 'on_register' ), 10, 1 );
		add_action( 'add_user_role', array( __CLASS__, 'on_add_role' ), 10, 2 );
		add_action( 'wp_set_password', array( __CLASS__, 'on_password' ), 10, 2 );
		add_action( 'profile_update', array( __CLASS__, 'on_profile_update' ), 10, 2 );
		add_action( 'wp_create_application_password', array( __CLASS__, 'on_application_password' ), 10, 1 );

		if ( is_admin() ) {
			add_filter( 'manage_users_columns', array( __CLASS__, 'add_column' ) );
			add_filter( 'manage_users_custom_column', array( __CLASS__, 'render_column' ), 10, 3 );
			add_filter( 'views_users', array( __CLASS__, 'add_view' ) );
			add_action( 'pre_get_users', array( __CLASS__, 'filter_view' ) );
			add_action( 'edit_user_profile', array( __CLASS__, 'render_profile' ) );
		}
	}

	/**
	 * Markera att ett nytt konto skapas.
	 *
	 * @param array $data   Kontots data.
	 * @param bool  $update Uppdateras ett befintligt konto?
	 * @return array
	 */
	public static function before_insert( $data, $update ) {
		if ( ! $update ) {
			self::$creating = true;
		}
		return $data;
	}

	/**
	 * Ett konto har skapats.
	 *
	 * @param int $user_id Kontots id.
	 */
	public static function on_register( $user_id ) {
		self::$creating = false;
		if ( self::is_privileged_user( $user_id ) ) {
			self::record( $user_id, 'created' );
			RCO_SSO_Admin_Watch::event( $user_id, 'created' );
		}
	}

	/**
	 * Kontot har fått en ny roll, antingen via set_role() eller add_role().
	 * Antecknas bara om rollen ger adminbehörighet och kontot inte redan hade
	 * det genom en annan roll. Vid set_role() är de gamla rollerna redan
	 * borttagna när hooken körs.
	 *
	 * @param int    $user_id Kontots id.
	 * @param string $role    Roll.
	 */
	public static function on_add_role( $user_id, $role ) {
		if ( self::$creating || ! self::is_privileged_role( $role ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		foreach ( $user ? (array) $user->roles : array() as $other ) {
			if ( $other !== $role && self::is_privileged_role( $other ) ) {
				return;
			}
		}
		self::record( $user_id, 'role', $role );
		RCO_SSO_Admin_Watch::event( $user_id, 'role', $role );
	}

	/**
	 * Lösenordet har bytts.
	 *
	 * @param string $password Nytt lösenord (används inte).
	 * @param int    $user_id  Kontots id.
	 */
	public static function on_password( $password, $user_id ) {
		if ( ! self::$creating && self::is_privileged_user( $user_id ) ) {
			self::record( $user_id, 'password' );
		}
	}

	/**
	 * Kontot har uppdaterats. Bara bytt e-post antecknas här.
	 *
	 * @param int     $user_id       Kontots id.
	 * @param WP_User $old_user_data Kontot före ändringen.
	 */
	public static function on_profile_update( $user_id, $old_user_data ) {
		$user = get_userdata( $user_id );
		if ( ! $user || ! $old_user_data instanceof WP_User ) {
			return;
		}
		if ( strtolower( $user->user_email ) !== strtolower( $old_user_data->user_email ) && self::is_privileged_user( $user ) ) {
			self::record( $user_id, 'email' );
		}
	}

	/**
	 * Ett applikationslösenord har skapats.
	 *
	 * @param int $user_id Kontots id.
	 */
	public static function on_application_password( $user_id ) {
		if ( self::is_privileged_user( $user_id ) ) {
			self::record( $user_id, 'app_password' );
		}
	}

	/**
	 * Anteckna en ändring, om den görs av ett personalkonto på ett annat konto
	 * som inte självt är ett personalkonto.
	 *
	 * @param int    $user_id Det ändrade kontot.
	 * @param string $what    Vad som ändrades.
	 * @param string $detail  Till exempel rollen.
	 */
	private static function record( $user_id, $what, $detail = '' ) {
		$actor_id = get_current_user_id();
		$user_id  = (int) $user_id;
		if ( ! $actor_id || $actor_id === $user_id || ! rco_sso_is_staff_user( $actor_id ) || rco_sso_is_staff_user( $user_id ) ) {
			return;
		}

		$actor   = get_userdata( $actor_id );
		$entries = self::entries( $user_id );
		$entries[] = array(
			'time'   => time(),
			'what'   => $what,
			'detail' => (string) $detail,
			'by'     => $actor ? strtolower( $actor->user_email ) : '',
			'by_oid' => (string) get_user_meta( $actor_id, 'rco_sso_oid', true ),
		);
		update_user_meta( $user_id, self::META, array_slice( $entries, -self::MAX_ENTRIES ) );
	}

	/**
	 * Kontots anteckningar, äldst först.
	 *
	 * @param int $user_id Kontots id.
	 * @return array[]
	 */
	public static function entries( $user_id ) {
		$entries = get_user_meta( (int) $user_id, self::META, true );
		return is_array( $entries ) ? array_values( $entries ) : array();
	}

	/**
	 * Ger rollen adminbehörighet?
	 *
	 * @param string $role Roll.
	 * @return bool
	 */
	public static function is_privileged_role( $role ) {
		$role = get_role( (string) $role );
		if ( ! $role ) {
			return false;
		}
		foreach ( self::PRIVILEGED_CAPS as $cap ) {
			if ( $role->has_cap( $cap ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Har kontot adminbehörighet?
	 *
	 * @param WP_User|int $user Konto.
	 * @return bool
	 */
	public static function is_privileged_user( $user ) {
		$user = $user instanceof WP_User ? $user : get_userdata( (int) $user );
		if ( ! $user ) {
			return false;
		}
		foreach ( self::PRIVILEGED_CAPS as $cap ) {
			if ( user_can( $user, $cap ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Namnet på en roll, översatt.
	 *
	 * @param string $role Roll.
	 * @return string
	 */
	public static function role_name( $role ) {
		$roles = wp_roles()->get_names();
		return isset( $roles[ $role ] ) ? translate_user_role( $roles[ $role ] ) : (string) $role;
	}

	/**
	 * Text för en anteckning.
	 *
	 * @param array $entry Anteckning.
	 * @return string
	 */
	private static function describe( $entry ) {
		$role  = self::role_name( (string) ( $entry['detail'] ?? '' ) );
		$texts = array(
			'created'      => __( 'Skapade kontot', 'rco-sso' ),
			/* translators: %s: roll */
			'role'         => sprintf( __( 'Gav rollen %s', 'rco-sso' ), $role ),
			'password'     => __( 'Bytte lösenord', 'rco-sso' ),
			'email'        => __( 'Bytte e-postadress', 'rco-sso' ),
			'app_password' => __( 'Skapade ett applikationslösenord', 'rco-sso' ),
		);
		$what = isset( $entry['what'], $texts[ $entry['what'] ] ) ? $texts[ $entry['what'] ] : (string) ( $entry['what'] ?? '' );

		/* translators: 1: ändring, 2: e-postadress, 3: datum */
		return sprintf( __( '%1$s (%2$s, %3$s)', 'rco-sso' ), $what, (string) ( $entry['by'] ?? '' ), wp_date( 'j M Y H:i', (int) ( $entry['time'] ?? 0 ) ) );
	}

	/**
	 * Kolumnen i användarlistan.
	 *
	 * @param array $columns Kolumner.
	 * @return array
	 */
	public static function add_column( $columns ) {
		$columns['rco_sso_changes'] = __( 'Ändrat av personal', 'rco-sso' );
		return $columns;
	}

	/**
	 * Senaste anteckningen och hur många fler som finns.
	 *
	 * @param string $output  Befintligt innehåll.
	 * @param string $column  Kolumn.
	 * @param int    $user_id Kontots id.
	 * @return string
	 */
	public static function render_column( $output, $column, $user_id ) {
		if ( 'rco_sso_changes' !== $column ) {
			return $output;
		}
		$entries = self::entries( $user_id );
		if ( ! $entries ) {
			return $output;
		}
		$html = esc_html( self::describe( end( $entries ) ) );
		if ( count( $entries ) > 1 ) {
			/* translators: %d: antal */
			$html .= '<br><a href="' . esc_url( get_edit_user_link( $user_id ) . '#rco-sso-changes' ) . '">' . esc_html( sprintf( _n( 'och %d till', 'och %d till', count( $entries ) - 1, 'rco-sso' ), count( $entries ) - 1 ) ) . '</a>';
		}
		return $html;
	}

	/**
	 * Vyn "Ändrade av personal" ovanför användarlistan.
	 *
	 * @param array $views Vyer.
	 * @return array
	 */
	public static function add_view( $views ) {
		$count = count( self::changed_user_ids() );
		if ( ! $count ) {
			return $views;
		}
		$current = isset( $_GET['rco_sso_changes'] ) ? ' class="current" aria-current="page"' : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$views['rco_sso_changes'] = sprintf(
			'<a href="%s"%s>%s <span class="count">(%d)</span></a>',
			esc_url( add_query_arg( 'rco_sso_changes', 1, admin_url( 'users.php' ) ) ),
			$current,
			esc_html__( 'Ändrade av personal', 'rco-sso' ),
			$count
		);
		return $views;
	}

	/**
	 * Visa bara de ändrade kontona när vyn är vald.
	 *
	 * @param WP_User_Query $query Frågan.
	 */
	public static function filter_view( $query ) {
		global $pagenow;
		if ( 'users.php' !== $pagenow || empty( $_GET['rco_sso_changes'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			return;
		}
		$query->set( 'meta_key', self::META ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
		$query->set( 'meta_compare', 'EXISTS' );
	}

	/**
	 * Id för konton med anteckningar.
	 *
	 * @return int[]
	 */
	private static function changed_user_ids() {
		return array_map(
			'intval',
			get_users(
				array(
					'fields'       => 'ID',
					'meta_key'     => self::META, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
					'meta_compare' => 'EXISTS',
				)
			)
		);
	}

	/**
	 * Hela historiken på kontots profilsida.
	 *
	 * @param WP_User $user Kontot.
	 */
	public static function render_profile( $user ) {
		$entries = self::entries( $user->ID );
		if ( ! $entries || ! current_user_can( 'list_users' ) ) {
			return;
		}
		echo '<h2 id="rco-sso-changes">' . esc_html__( 'Ändrat av personal', 'rco-sso' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'Ändringar som Reklam & Co:s personal har gjort på det här kontot. Gå igenom kontot om personen har slutat.', 'rco-sso' ) . '</p><ul>';
		foreach ( array_reverse( $entries ) as $entry ) {
			echo '<li>' . esc_html( self::describe( $entry ) ) . '</li>';
		}
		echo '</ul>';
	}
}
