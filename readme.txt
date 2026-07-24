=== Login Shield ===
Contributors: mrshahbaznns
Donate link: https://github.com/mrshahbazdev/login-shield
Tags: security, login, brute force, ip block, lockout
Requires at least: 6.5
Tested up to: 7.0
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Limit login attempts, log failures, block IPs and display custom lockout messages.

== Description ==

Login Shield protects your WordPress login form from brute-force attacks by limiting failed login attempts, blocking IPs for a configurable time, and logging all login events.

Features:

* Set max failed attempts and lockout duration.
* Per-IP attempt tracking with a sliding time window.
* Whitelist and blacklist IPs (supports wildcards and CIDR).
* Custom lockout message shown on the login form.
* Dashboard with failed attempts, lockouts and currently blocked IPs.
* Detailed log of failed, locked and successful login events.

== Installation ==

1. Upload the `login-shield` folder to `wp-content/plugins/`.
2. Activate the plugin.
3. Go to **Tools > Login Shield** to configure settings and view logs.

== Frequently Asked Questions ==

= Does it work with custom login pages? =
It hooks into the standard `wp-authenticate` and `wp_login_failed` actions, so it works with most login forms including custom pages that use `wp_signon()`.

= Can I whitelist my office IP? =
Yes. Add IPs, wildcard ranges (e.g. `192.168.1.*`) or CIDR ranges (e.g. `192.168.1.0/24`) to the Whitelist field.

== Changelog ==

= 1.0.0 =
* Initial release.
