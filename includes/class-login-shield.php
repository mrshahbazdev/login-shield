<?php
/**
 * Login Shield
 *
 * @package Login_Shield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Login_Shield
 */
class Login_Shield {

	/**
	 * Option key for settings.
	 */
	const SETTINGS_OPTION = 'login_shield_settings';

	/**
	 * Option key for logs.
	 */
	const LOGS_OPTION = 'login_shield_logs';

	/**
	 * Initialize hooks.
	 */
	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'add_menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'save_settings' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue_assets' ) );

		add_filter( 'authenticate', array( __CLASS__, 'check_authenticate' ), 25, 3 );
		add_action( 'wp_login_failed', array( __CLASS__, 'log_failed_attempt' ) );
		add_action( 'wp_login', array( __CLASS__, 'clear_attempts_on_success' ), 10, 2 );
	}

	/**
	 * Add admin page.
	 */
	public static function add_menu() {
		add_management_page(
			esc_html__( 'Login Shield', 'login-shield' ),
			esc_html__( 'Login Shield', 'login-shield' ),
			'manage_options',
			'login-shield',
			array( __CLASS__, 'render_page' )
		);
	}

	/**
	 * Enqueue assets.
     *
     * @param string $hook Current admin page hook.
     */
	public static function enqueue_assets( $hook ) {
		if ( 'tools_page_login-shield' !== $hook ) {
			return;
		}
		wp_enqueue_style( 'ls-admin', LS_URL . 'assets/css/admin.css', array(), LS_VERSION );
		wp_enqueue_script( 'ls-admin', LS_URL . 'assets/js/admin.js', array(), LS_VERSION, true );
	}

	/**
	 * Get default settings.
     *
     * @return array
     */
	public static function default_settings() {
		return array(
			'max_attempts'      => 5,
			'lockout_duration'  => 15,
			'attempt_window'    => 5,
			'lockout_message'   => __( 'Too many failed login attempts. Please try again later.', 'login-shield' ),
			'whitelist_ips'     => '',
			'blacklist_ips'     => '',
		);
	}

	/**
	 * Get settings.
     *
     * @return array
     */
	public static function get_settings() {
		$settings = get_option( self::SETTINGS_OPTION, array() );
		return wp_parse_args( $settings, self::default_settings() );
	}

	/**
	 * Get client IP.
     *
     * @return string
     */
	public static function get_ip() {
		$ip = '';
		if ( ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
			$ip = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
		}
		if ( ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
			$ips = explode( ',', sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) );
			$ip  = trim( $ips[0] );
		}
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '0.0.0.0';
	}

	/**
	 * Check if an IP is in a list (supports wildcards and CIDR).
     *
     * @param string $ip   IP address.
     * @param string $list Newline separated list.
     * @return bool
     */
	private static function ip_in_list( $ip, $list ) {
		if ( empty( $list ) ) {
			return false;
		}
		$lines = array_map( 'trim', explode( "\n", $list ) );
		foreach ( $lines as $line ) {
			if ( empty( $line ) ) {
				continue;
			}
			if ( $line === $ip ) {
				return true;
			}
			if ( strpos( $line, '*' ) !== false ) {
				$pattern = '/^' . str_replace( array( '.', '*' ), array( '\\.', '.*' ), $line ) . '$/';
				if ( preg_match( $pattern, $ip ) ) {
					return true;
				}
			}
			if ( strpos( $line, '/' ) !== false && self::ip_in_cidr( $ip, $line ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Check if IP is in CIDR range.
     *
     * @param string $ip    IP address.
     * @param string $cidr  CIDR range.
     * @return bool
     */
	private static function ip_in_cidr( $ip, $cidr ) {
		list( $subnet, $mask ) = explode( '/', $cidr );
		if ( ! filter_var( $subnet, FILTER_VALIDATE_IP ) || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		$mask  = (int) $mask;
		$ip    = ip2long( $ip );
		$subnet = ip2long( $subnet );
		if ( false === $ip || false === $subnet ) {
			return false;
		}
		$mask = -1 << ( 32 - $mask );
		return ( $ip & $mask ) === ( $subnet & $mask );
	}

	/**
	 * Check authenticate filter.
     *
     * @param WP_User|WP_Error|null $user     User object.
     * @param string                $username Username.
     * @param string                $password Password.
     * @return WP_User|WP_Error|null
     */
	public static function check_authenticate( $user, $username, $password ) {
		$ip       = self::get_ip();
		$settings = self::get_settings();

		if ( self::ip_in_list( $ip, $settings['whitelist_ips'] ) ) {
			return $user;
		}

		if ( self::ip_in_list( $ip, $settings['blacklist_ips'] ) ) {
			return new WP_Error( 'ls_blacklisted', esc_html( $settings['lockout_message'] ) );
		}

		if ( self::is_locked( $ip ) ) {
			return new WP_Error( 'ls_locked', esc_html( $settings['lockout_message'] ) );
		}

		return $user;
	}

	/**
	 * Check if IP is locked.
     *
     * @param string $ip IP address.
     * @return bool
     */
	public static function is_locked( $ip ) {
		$transient = get_transient( 'login_shield_lock_' . md5( $ip ) );
		return false !== $transient;
	}

	/**
	 * Log failed attempt.
     *
     * @param string $username Username.
     */
	public static function log_failed_attempt( $username ) {
		$ip       = self::get_ip();
		$settings = self::get_settings();

		if ( self::ip_in_list( $ip, $settings['whitelist_ips'] ) || self::is_locked( $ip ) ) {
			return;
		}

		self::add_log( $ip, $username, 'failed' );

		$attempts = get_transient( 'login_shield_attempts_' . md5( $ip ) );
		if ( ! is_array( $attempts ) ) {
			$attempts = array();
		}
		$attempts[] = time();

		$window = max( 1, intval( $settings['attempt_window'] ) ) * MINUTE_IN_SECONDS;
		$cutoff = time() - $window;
		$attempts = array_filter( $attempts, function( $t ) use ( $cutoff ) { return $t >= $cutoff; } );

		set_transient( 'login_shield_attempts_' . md5( $ip ), array_values( $attempts ), $window );

		if ( count( $attempts ) >= intval( $settings['max_attempts'] ) ) {
			$duration = max( 1, intval( $settings['lockout_duration'] ) ) * MINUTE_IN_SECONDS;
			set_transient( 'login_shield_lock_' . md5( $ip ), $ip, $duration );
			self::add_log( $ip, $username, 'locked' );
		}
	}

	/**
	 * Clear attempts on successful login.
     *
     * @param string  $user_login Username.
     * @param WP_User $user       User object.
     */
	public static function clear_attempts_on_success( $user_login, $user ) {
		$ip = self::get_ip();
		delete_transient( 'login_shield_attempts_' . md5( $ip ) );
		delete_transient( 'login_shield_lock_' . md5( $ip ) );
		self::add_log( $ip, $user_login, 'success' );
	}

	/**
	 * Add log entry.
     *
     * @param string $ip       IP address.
     * @param string $username Username.
     * @param string $status   Status.
     */
	private static function add_log( $ip, $username, $status ) {
		$logs   = get_option( self::LOGS_OPTION, array() );
		$logs[] = array(
			'time'     => current_time( 'mysql' ),
			'ip'       => $ip,
			'username' => sanitize_user( $username ),
			'status'   => $status,
		);
		if ( count( $logs ) > 200 ) {
			$logs = array_slice( $logs, -200 );
		}
		update_option( self::LOGS_OPTION, $logs, false );
	}

	/**
	 * Get logs.
     *
     * @return array
     */
	public static function get_logs() {
		$logs = get_option( self::LOGS_OPTION, array() );
		return is_array( $logs ) ? array_reverse( $logs ) : array();
	}

	/**
	 * Get blocked IPs.
     *
     * @return array
     */
	public static function get_blocked_ips() {
		global $wpdb;
		$rows = $wpdb->get_results( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE '_transient_login_shield_lock_%'" );
		$blocked = array();
		foreach ( $rows as $row ) {
			$name    = substr( $row->option_name, 11 );
			$timeout = get_option( '_transient_timeout_' . $name );
			if ( $timeout && $timeout > time() ) {
				$ip = get_transient( $name );
				if ( $ip ) {
					$blocked[] = array(
						'ip'      => $ip,
						'expires' => $timeout,
					);
				}
			}
		}
		return $blocked;
	}

	/**
	 * Save settings.
     */
	public static function save_settings() {
		if ( ! isset( $_POST['ls_save_settings'] ) || ! isset( $_POST['_wpnonce'] ) ) {
			return;
		}

		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		if ( ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ), 'ls_settings' ) ) {
			return;
		}

		$settings = self::get_settings();
		$settings['max_attempts']     = absint( $_POST['ls_max_attempts'] );
		$settings['lockout_duration'] = absint( $_POST['ls_lockout_duration'] );
		$settings['attempt_window']   = absint( $_POST['ls_attempt_window'] );
		$settings['lockout_message']  = sanitize_textarea_field( wp_unslash( $_POST['ls_lockout_message'] ) );
		$settings['whitelist_ips']    = sanitize_textarea_field( wp_unslash( $_POST['ls_whitelist_ips'] ) );
		$settings['blacklist_ips']    = sanitize_textarea_field( wp_unslash( $_POST['ls_blacklist_ips'] ) );

		update_option( self::SETTINGS_OPTION, $settings );
		wp_safe_redirect( add_query_arg( 'ls_updated', '1', wp_get_referer() ) );
		exit;
	}

	/**
	 * Render admin page.
     */
	public static function render_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission.', 'login-shield' ) );
		}

		$tab      = isset( $_GET['tab'] ) ? sanitize_text_field( wp_unslash( $_GET['tab'] ) ) : 'dashboard';
		$settings = self::get_settings();
		?>
		<div class="wrap ls-wrap">
			<h1><?php echo esc_html( get_admin_page_title() ); ?></h1>
			<?php settings_errors( 'login_shield' ); ?>
			<?php if ( isset( $_GET['ls_updated'] ) ) : ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Settings saved.', 'login-shield' ); ?></p></div>
			<?php endif; ?>

			<nav class="ls-tabs">
				<a href="<?php echo esc_url( add_query_arg( 'tab', 'dashboard' ) ); ?>" class="<?php echo 'dashboard' === $tab ? 'active' : ''; ?>"><?php esc_html_e( 'Dashboard', 'login-shield' ); ?></a>
				<a href="<?php echo esc_url( add_query_arg( 'tab', 'logs' ) ); ?>" class="<?php echo 'logs' === $tab ? 'active' : ''; ?>"><?php esc_html_e( 'Logs', 'login-shield' ); ?></a>
				<a href="<?php echo esc_url( add_query_arg( 'tab', 'settings' ) ); ?>" class="<?php echo 'settings' === $tab ? 'active' : ''; ?>"><?php esc_html_e( 'Settings', 'login-shield' ); ?></a>
			</nav>

			<?php
			switch ( $tab ) {
				case 'logs':
					self::render_logs();
					break;
				case 'settings':
					self::render_settings( $settings );
					break;
				default:
					self::render_dashboard( $settings );
					break;
			}
			?>
		</div>
		<?php
	}

	/**
	 * Render dashboard.
     *
     * @param array $settings Settings.
     */
	private static function render_dashboard( $settings ) {
		$logs    = self::get_logs();
		$blocked = self::get_blocked_ips();
		$failed  = 0;
		$locked  = 0;
		foreach ( $logs as $log ) {
			if ( 'failed' === $log['status'] ) {
				$failed++;
			} elseif ( 'locked' === $log['status'] ) {
				$locked++;
			}
		}
		?>
		<div class="ls-dashboard">
			<div class="ls-summary">
				<div class="ls-summary-card failed">
					<span class="ls-summary-label"><?php esc_html_e( 'Failed Attempts', 'login-shield' ); ?></span>
					<span class="ls-summary-value"><?php echo esc_html( number_format_i18n( $failed ) ); ?></span>
				</div>
				<div class="ls-summary-card locked">
					<span class="ls-summary-label"><?php esc_html_e( 'Lockouts', 'login-shield' ); ?></span>
					<span class="ls-summary-value"><?php echo esc_html( number_format_i18n( $locked ) ); ?></span>
				</div>
				<div class="ls-summary-card blocked">
					<span class="ls-summary-label"><?php esc_html_e( 'Currently Blocked', 'login-shield' ); ?></span>
					<span class="ls-summary-value"><?php echo esc_html( number_format_i18n( count( $blocked ) ) ); ?></span>
				</div>
			</div>

			<h2><?php esc_html_e( 'Currently Blocked IPs', 'login-shield' ); ?></h2>
			<?php if ( empty( $blocked ) ) : ?>
				<p><?php esc_html_e( 'No IPs are currently blocked.', 'login-shield' ); ?></p>
			<?php else : ?>
				<table class="widefat ls-table">
					<thead>
						<tr>
							<th><?php esc_html_e( 'IP Hash', 'login-shield' ); ?></th>
							<th><?php esc_html_e( 'Expires', 'login-shield' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $blocked as $item ) : ?>
							<tr>
								<td><code><?php echo esc_html( $item['ip'] ); ?></code></td>
								<td><?php echo esc_html( human_time_diff( time(), $item['expires'] ) ); ?></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Render logs.
     */
	private static function render_logs() {
		$logs = self::get_logs();
		?>
		<h2><?php esc_html_e( 'Recent Login Events', 'login-shield' ); ?></h2>
		<?php if ( empty( $logs ) ) : ?>
			<p><?php esc_html_e( 'No logs yet.', 'login-shield' ); ?></p>
		<?php else : ?>
			<table class="widefat ls-table">
				<thead>
					<tr>
						<th><?php esc_html_e( 'Time', 'login-shield' ); ?></th>
						<th><?php esc_html_e( 'IP', 'login-shield' ); ?></th>
						<th><?php esc_html_e( 'Username', 'login-shield' ); ?></th>
						<th><?php esc_html_e( 'Status', 'login-shield' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php foreach ( $logs as $log ) : ?>
						<tr>
							<td><?php echo esc_html( $log['time'] ); ?></td>
							<td><code><?php echo esc_html( $log['ip'] ); ?></code></td>
							<td><?php echo esc_html( $log['username'] ); ?></td>
							<td>
								<span class="ls-status <?php echo esc_attr( $log['status'] ); ?>">
									<?php echo esc_html( ucfirst( $log['status'] ) ); ?>
								</span>
							</td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>
		<?php endif; ?>
		<?php
	}

	/**
	 * Render settings.
     *
     * @param array $settings Settings.
     */
	private static function render_settings( $settings ) {
		?>
		<form method="post" class="ls-form">
			<?php wp_nonce_field( 'ls_settings' ); ?>
			<table class="form-table">
				<tr>
					<th scope="row"><label for="ls_max_attempts"><?php esc_html_e( 'Max Failed Attempts', 'login-shield' ); ?></label></th>
					<td>
						<input type="number" name="ls_max_attempts" id="ls_max_attempts" value="<?php echo esc_attr( $settings['max_attempts'] ); ?>" min="1" class="small-text">
						<p class="description"><?php esc_html_e( 'Number of failed attempts before an IP is locked out.', 'login-shield' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="ls_attempt_window"><?php esc_html_e( 'Attempt Window', 'login-shield' ); ?></label></th>
					<td>
						<input type="number" name="ls_attempt_window" id="ls_attempt_window" value="<?php echo esc_attr( $settings['attempt_window'] ); ?>" min="1" class="small-text"> <?php esc_html_e( 'minutes', 'login-shield' ); ?>
						<p class="description"><?php esc_html_e( 'Time period in which failed attempts are counted.', 'login-shield' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="ls_lockout_duration"><?php esc_html_e( 'Lockout Duration', 'login-shield' ); ?></label></th>
					<td>
						<input type="number" name="ls_lockout_duration" id="ls_lockout_duration" value="<?php echo esc_attr( $settings['lockout_duration'] ); ?>" min="1" class="small-text"> <?php esc_html_e( 'minutes', 'login-shield' ); ?>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="ls_lockout_message"><?php esc_html_e( 'Lockout Message', 'login-shield' ); ?></label></th>
					<td>
						<textarea name="ls_lockout_message" id="ls_lockout_message" rows="3" class="large-text"><?php echo esc_textarea( $settings['lockout_message'] ); ?></textarea>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="ls_whitelist_ips"><?php esc_html_e( 'Whitelist IPs', 'login-shield' ); ?></label></th>
					<td>
						<textarea name="ls_whitelist_ips" id="ls_whitelist_ips" rows="4" class="large-text"><?php echo esc_textarea( $settings['whitelist_ips'] ); ?></textarea>
						<p class="description"><?php esc_html_e( 'One per line. Supports wildcards (192.168.1.*) and CIDR.', 'login-shield' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="ls_blacklist_ips"><?php esc_html_e( 'Blacklist IPs', 'login-shield' ); ?></label></th>
					<td>
						<textarea name="ls_blacklist_ips" id="ls_blacklist_ips" rows="4" class="large-text"><?php echo esc_textarea( $settings['blacklist_ips'] ); ?></textarea>
						<p class="description"><?php esc_html_e( 'One per line. Always block these IPs.', 'login-shield' ); ?></p>
					</td>
				</tr>
			</table>
			<?php submit_button( __( 'Save Settings', 'login-shield' ), 'primary', 'ls_save_settings' ); ?>
		</form>
		<?php
	}
}
