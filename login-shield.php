<?php
/**
 * Plugin Name: Login Shield
 * Description: Limit login attempts, log failures, block IPs and display custom lockout messages.
 * Version: 1.0.0
 * Author: mrshahbazdev
 * Author URI: https://github.com/mrshahbazdev
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: login-shield
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'LS_VERSION', '1.0.0' );
define( 'LS_FILE', __FILE__ );
define( 'LS_DIR', plugin_dir_path( __FILE__ ) );
define( 'LS_URL', plugin_dir_url( __FILE__ ) );

require_once LS_DIR . 'includes/class-login-shield.php';

add_action( 'plugins_loaded', array( 'Login_Shield', 'init' ) );
