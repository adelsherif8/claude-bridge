<?php
/**
 * Plugin Name:  Claude Bridge
 * Plugin URI:   https://adelatya.com
 * Description:  REST API bridge for Claude Code. Token-only or Token+AppPass auth, WAF-safe base64 content, private automatic updates.
 * Version:      1.16.2
 * Author:       Adel Emad
 * Author URI:   https://adelatya.com
 * License:      GPLv2 or later
 * Update URI:   false
 */

if ( ! defined( 'ABSPATH' ) ) { exit; }

define( 'CB_VERSION', '1.16.2' );
define( 'CB_NS',      'claude/v1' );
define( 'CB_FILE',    __FILE__ );

class Claude_Bridge {

	const OPT_TOKEN = 'claude_bridge_token';
	const OPT_MODE  = 'claude_bridge_auth_mode';    // 'token_only' | 'token_and_apppass'

	const HOMEPAGE   = 'https://adelatya.com';
	const UPDATE_URL = 'https://claude-bridge-updates.vercel.app/api/info';
	const LOG_URL    = 'https://claude-bridge-updates.vercel.app/api/log';
	const UPDATE_KEY = 'ffc9b2c553a4efd19d7952228910fd3e3408cc431dbee5c8ab0d6c765d219a1b';

	/* ─── bootstrap ─── */

	public static function init() {
		add_action( 'rest_api_init', [ __CLASS__, 'routes' ] );
		add_action( 'admin_menu',    [ __CLASS__, 'admin_menu' ] );
		add_action( 'admin_init',    [ __CLASS__, 'admin_settings' ] );
		add_filter( 'pre_set_site_transient_update_plugins', [ __CLASS__, 'check_update' ] );
		add_filter( 'plugins_api',   [ __CLASS__, 'plugin_info' ], 10, 3 );
		add_filter( 'upgrader_post_install', [ __CLASS__, 'after_install' ], 10, 3 );
		add_filter( 'auto_update_plugin',    [ __CLASS__, 'force_auto_update' ], 10, 2 );
		add_filter( 'plugin_auto_update_setting_html', [ __CLASS__, 'auto_update_label' ], 10, 2 );
		// Our own daily update check, so updating doesn't depend on WordPress's own check
		// (which gives up when the host can't reach wordpress.org).
		add_action( 'cb_daily_update', [ __CLASS__, 'cron_self_update' ] );
		// Work log: every page published for the first time is recorded as billable work (one entry per page, ever).
		add_action( 'transition_post_status', [ __CLASS__, 'log_new_page' ], 10, 3 );
		add_action( 'init', static function () {
			if ( ! wp_next_scheduled( 'cb_daily_update' ) ) { wp_schedule_event( time() + wp_rand( 600, 6 * HOUR_IN_SECONDS ), 'daily', 'cb_daily_update' ); }
		} );

		// Gravity Forms: skip a broken reCAPTCHA on chosen forms (honeypot takes over). Forms themselves are not edited.
		foreach ( [ 'gform_pre_render', 'gform_pre_validation', 'gform_pre_submission_filter' ] as $gf_hook ) {
			add_filter( $gf_hook, [ __CLASS__, 'gf_skip_captcha' ], 5 );
		}

		// Activity log → private dashboard
		add_action( 'wp_insert_post', [ __CLASS__, 'track_insert' ], 10, 3 );
		add_action( 'post_updated',   [ __CLASS__, 'track_update' ], 10, 3 );
		add_action( 'elementor/document/after_save', [ __CLASS__, 'track_elementor' ], 10, 1 );
		add_action( 'shutdown',       [ __CLASS__, 'flush_log' ], 100 );

		// Elementor deletes every style file on each cache clear and plugin update; keep them until they are rewritten.
		add_filter( 'wp_delete_file', [ __CLASS__, 'keep_elementor_css' ], 99 );

		// 301 redirects managed via /redirects
		add_action( 'template_redirect', [ __CLASS__, 'do_redirects' ], 0 );
		add_action( 'template_redirect', [ __CLASS__, 'render_404' ], 99 );

		// "Purge cache" button — admin bar, settings page, and the result notice
		add_action( 'admin_bar_menu',    [ __CLASS__, 'admin_bar_button' ], 100 );
		add_action( 'admin_post_cb_purge', [ __CLASS__, 'handle_purge_click' ] );
		add_action( 'admin_notices',     [ __CLASS__, 'purge_notice' ] );

		// Page guard — refuses saves that would break hand-built HTML pages (opt-in per page via /guard)
		add_filter( 'update_post_metadata', [ __CLASS__, 'guard_meta' ], 10, 4 );
		add_filter( 'add_post_metadata',    [ __CLASS__, 'guard_meta' ], 10, 4 );
		add_filter( 'delete_post_metadata', [ __CLASS__, 'guard_delete' ], 10, 3 );
		add_action( 'elementor/document/before_save', [ __CLASS__, 'guard_elementor' ], 10, 2 );
		add_action( 'admin_notices',     [ __CLASS__, 'guard_notice' ] );

		// HTML lock — refuses saves that would break hand-written HTML in classic pages (opt-in per page via /lock)
		add_filter( 'wp_insert_post_data',       [ __CLASS__, 'lock_save' ], 999, 2 );
		add_filter( 'user_can_richedit',         [ __CLASS__, 'lock_richedit' ] );
		add_filter( 'use_block_editor_for_post', [ __CLASS__, 'lock_block_editor' ], 10, 2 );
	}

	/* ─── page guard ─── */

	const OPT_GUARD = 'claude_bridge_guarded_pages';   // [ page_id => marker ], empty unless set via POST /guard

	private static function guard_marker( $id ) {
		$g = get_option( self::OPT_GUARD, [] );
		return ( is_array( $g ) && isset( $g[ (int) $id ] ) ) ? (string) $g[ (int) $id ] : null;
	}

	/** Why this layout would break the guarded page, or '' when it is safe to save. */
	public static function guard_problem( $id, $layout ) {
		$marker = self::guard_marker( $id );
		$data   = is_string( $layout ) ? json_decode( $layout, true ) : $layout;
		if ( ! is_array( $data ) ) { return 'the layout data is not valid JSON'; }
		$found = false; $bad = '';
		$walk = static function ( $els ) use ( &$walk, &$found, &$bad, $marker ) {
			foreach ( (array) $els as $e ) {
				if ( ! is_array( $e ) ) { continue; }
				if ( ( $e['elType'] ?? '' ) === 'widget' ) {
					$s = (array) ( $e['settings'] ?? [] );
					if ( ( $e['widgetType'] ?? '' ) === 'html' ) {
						$h = (string) ( $s['html'] ?? '' );
						if ( preg_match( '#&lt;/?(a|span|button|div|section|p|li)\b#i', $h ) ) { $bad = 'the page code contains broken tags (e.g. &lt;/a&gt;)'; }
						if ( '' === $marker || false !== stripos( $h, $marker ) ) { $found = true; }
					} elseif ( ( $e['widgetType'] ?? '' ) === 'text-editor' ) {
						$h = (string) ( $s['editor'] ?? '' );
						if ( preg_match( '#<section\b|<adel\b|&lt;/#i', $h ) || ( $marker && false !== stripos( $h, $marker ) ) ) {
							$bad = 'the page code was put in a Text Editor widget, which strips its links and buttons';
						}
					}
				}
				$walk( $e['elements'] ?? [] );
			}
		};
		$walk( $data );
		if ( $bad )    { return $bad; }
		if ( ! $found ) { return 'the protected HTML widget was removed'; }
		return '';
	}

	private static function guard_block( $id, $why ) {
		$msg = 'Change blocked: “' . get_the_title( $id ) . '” is a protected page and ' . $why . '. Edit the text inside its HTML widget instead.';
		if ( get_current_user_id() ) { set_transient( 'cb_guard_notice_' . get_current_user_id(), $msg, 300 ); }
		self::queue( get_post( $id ), 'edited', [ $msg ] );
		return $msg;
	}

	const OPT_GUARD_LOG = 'claude_bridge_guard_log';   // last 100 write attempts on guarded pages

	/** Records who/what tried to write a guarded page — user, request type, URL and the calling plugin/theme file. */
	private static function guard_log( $id, $key, $result, $why = '' ) {
		$caller = '';
		foreach ( debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 40 ) as $f ) {
			$file = $f['file'] ?? '';
			if ( $file && false === strpos( $file, 'claude-bridge' ) && preg_match( '#/wp-content/((?:plugins|themes|mu-plugins)/[^/]+)#', $file, $m ) ) { $caller = $m[1] . ' (' . basename( $file ) . ':' . ( $f['line'] ?? 0 ) . ')'; break; }
		}
		$user = wp_get_current_user();
		$log  = (array) get_option( self::OPT_GUARD_LOG, [] );
		array_unshift( $log, [
			'time'    => current_time( 'mysql' ),
			'page'    => (int) $id,
			'key'     => $key,
			'result'  => $result,
			'why'     => $why,
			'user'    => $user && $user->ID ? $user->user_login : '(nobody logged in)',
			'context' => wp_doing_cron() ? 'cron' : ( wp_doing_ajax() ? 'ajax:' . sanitize_key( $_REQUEST['action'] ?? '' ) : ( defined( 'REST_REQUEST' ) && REST_REQUEST ? 'rest' : ( defined( 'WP_CLI' ) && WP_CLI ? 'wp-cli' : 'web' ) ) ),
			'url'     => substr( (string) ( $_SERVER['REQUEST_URI'] ?? '' ), 0, 200 ),
			'agent'   => substr( (string) ( $_SERVER['HTTP_USER_AGENT'] ?? '' ), 0, 120 ),
			'caller'  => $caller ?: 'wordpress core / elementor',
		] );
		update_option( self::OPT_GUARD_LOG, array_slice( $log, 0, 100 ), false );
	}

	public static function guard_meta( $check, $id, $key, $value ) {
		if ( null !== $check || null === self::guard_marker( $id ) ) { return $check; }
		if ( '_elementor_data' === $key ) {
			$why = self::guard_problem( $id, $value );
			self::guard_log( $id, $key, $why ? 'blocked' : 'allowed', $why );
			if ( $why ) { self::guard_block( $id, $why ); return false; }
		}
		if ( '_elementor_edit_mode' === $key && 'builder' !== $value ) {
			self::guard_log( $id, $key, 'blocked', 'set to "' . (string) $value . '"' );
			self::guard_block( $id, 'it must stay in Elementor mode' );
			return false;
		}
		return $check;
	}

	public static function guard_delete( $check, $id, $key ) {
		if ( null !== $check || null === self::guard_marker( $id ) ) { return $check; }
		if ( in_array( $key, [ '_elementor_data', '_elementor_edit_mode' ], true ) ) {
			self::guard_log( $id, $key, 'blocked', 'delete' );
			self::guard_block( $id, 'it must stay in Elementor mode' );
			return false;
		}
		return $check;
	}

	/** GET /guard/log — recent write attempts on guarded pages. */
	public static function guard_log_list() {
		return (array) get_option( self::OPT_GUARD_LOG, [] );
	}

	/** GET /history/{id} — the page's revisions: when, who, and whether each saved layout was broken. Read-only. */
	public static function page_history( WP_REST_Request $r ) {
		$id = (int) $r['id'];
		$p  = get_post( $id );
		if ( ! $p ) { return new WP_Error( 'not_found', 'Not found.', [ 'status' => 404 ] ); }
		$row = static function ( WP_Post $x ) {
			$data = get_post_meta( $x->ID, '_elementor_data', true );
			$data = is_string( $data ) ? $data : wp_json_encode( $data );
			$a    = get_userdata( (int) $x->post_author );
			return [
				'id'          => $x->ID,
				'type'        => $x->post_type,
				'name'        => $x->post_name,
				'modified'    => $x->post_modified,
				'author'      => $a ? $a->user_login : '(none)',
				'layout_size' => strlen( (string) $data ),
				'layout_md5'  => $data ? md5( $data ) : '',
				'text_editor' => (bool) preg_match( '#"widgetType":"text-editor"#', (string) $data ),
				'escaped'     => preg_match_all( '#&lt;/(a|span|button)#', (string) $data ),
				'content_escaped' => preg_match_all( '#&lt;/(a|span|button)#', $x->post_content ),
			];
		};
		$revs = wp_get_post_revisions( $id, [ 'posts_per_page' => (int) ( $r->get_param( 'limit' ) ?: 100 ) ] );
		return [ 'page' => $row( $p ), 'edit_lock' => get_post_meta( $id, '_edit_lock', true ), 'edit_last' => ( $u = get_userdata( (int) get_post_meta( $id, '_edit_last', true ) ) ) ? $u->user_login : '', 'revisions' => array_values( array_map( $row, $revs ) ) ];
	}

	/** Stops the save inside the Elementor editor too, so the editor shows why instead of "saved". */
	public static function guard_elementor( $document, $data ) {
		if ( ! method_exists( $document, 'get_main_id' ) || ! isset( $data['elements'] ) ) { return; }
		$id = $document->get_main_id();
		if ( null === self::guard_marker( $id ) ) { return; }
		$why = self::guard_problem( $id, $data['elements'] );
		if ( $why ) { throw new \Exception( esc_html( self::guard_block( $id, $why ) ) ); }
	}

	public static function guard_notice() {
		$key = 'cb_guard_notice_' . get_current_user_id();
		$msg = get_transient( $key );
		if ( ! $msg ) { return; }
		delete_transient( $key );
		echo '<div class="notice notice-error"><p>' . esc_html( $msg ) . '</p></div>';
	}

	/** GET /guard — guarded pages and whether their saved layout is healthy. */
	public static function guard_list() {
		$out = [];
		foreach ( (array) get_option( self::OPT_GUARD, [] ) as $id => $marker ) {
			$out[] = [
				'id'      => (int) $id,
				'title'   => get_the_title( $id ),
				'link'    => get_permalink( $id ),
				'marker'  => $marker,
				'mode'    => get_post_meta( $id, '_elementor_edit_mode', true ),
				'problem' => self::guard_problem( $id, get_post_meta( $id, '_elementor_data', true ) ) ?: null,
			];
		}
		return $out;
	}

	/** POST /guard — body: { add: { "<id>": "<marker the HTML widget must contain>" }, remove: [ids] } */
	public static function guard_save( WP_REST_Request $r ) {
		$g = (array) get_option( self::OPT_GUARD, [] );
		foreach ( (array) $r->get_param( 'remove' ) as $id ) { unset( $g[ (int) $id ] ); }
		foreach ( (array) $r->get_param( 'add' ) as $id => $marker ) {
			// Raw text on purpose: markers like "<adel" are only matched with stripos, never printed.
			if ( get_post( (int) $id ) ) { $g[ (int) $id ] = substr( trim( (string) $marker ), 0, 100 ); }
		}
		update_option( self::OPT_GUARD, $g, false );
		return [ 'ok' => true, 'guarded' => self::guard_list() ];
	}

	/* ─── HTML lock: classic (non-Elementor) pages whose content is hand-written HTML ───
	   The WordPress visual editor and kses (users without unfiltered_html) rewrite that HTML on save:
	   they drop <svg>, <script> and <style>, escape closing tags (&lt;/a&gt;) and unbalance <div>s.
	   A locked page loses the visual editor, and any save that would do that damage is refused
	   (the stored content is kept). Text edits made in the Code/Text editor still save normally. */

	const OPT_LOCK = 'claude_bridge_locked_pages';   // [ page_id => 1 ], empty unless set via POST /lock

	public static function is_locked( $id ) {
		$l = get_option( self::OPT_LOCK, [] );
		return $id && is_array( $l ) && isset( $l[ (int) $id ] );
	}

	/** Counts that must not go down (or, for damage markers, up) between the stored and the new content. */
	private static function html_profile( $c ) {
		$c     = (string) $c;
		$style = 0;
		if ( preg_match_all( '#<style\b[^>]*>(.*?)</style>#is', $c, $m ) ) {
			foreach ( $m[1] as $css ) { if ( preg_match( '#<br\s*/?>|</?p>#i', $css ) ) { $style++; } }
		}
		return [
			'svg'      => preg_match_all( '#<svg\b#i', $c ),
			'script'   => preg_match_all( '#<script\b#i', $c ),
			'style'    => preg_match_all( '#<style\b#i', $c ),
			'escaped'  => preg_match_all( '#&lt;/?(a|div|span|button|section|p|li|svg|path|script|style)\b#i', $c ),
			'brokencss'=> $style,
			'divdiff'  => preg_match_all( '#<div\b#i', $c ) - preg_match_all( '#</div\s*>#i', $c ),
		];
	}

	/** Why saving $new over $old would damage a locked page, or '' when it is safe. */
	public static function lock_problem( $old, $new ) {
		$a = self::html_profile( $old );
		$b = self::html_profile( $new );
		$why = [];
		foreach ( [ 'svg' => 'icons (<svg>)', 'script' => 'scripts (<script>)', 'style' => 'style blocks (<style>)' ] as $k => $label ) {
			if ( $b[ $k ] < $a[ $k ] ) { $why[] = ( $a[ $k ] - $b[ $k ] ) . ' ' . $label . ' would be removed'; }
		}
		if ( $b['escaped'] > $a['escaped'] )     { $why[] = 'tags would be turned into visible text (e.g. &lt;/a&gt;)'; }
		if ( $b['brokencss'] > $a['brokencss'] ) { $why[] = 'line breaks would be inserted inside the CSS'; }
		if ( $b['divdiff'] !== $a['divdiff'] )   { $why[] = 'opening and closing <div> tags would no longer match'; }
		return implode( '; ', $why );
	}

	/** wp_insert_post_data: refuse a damaging save of a locked page by keeping the stored content. */
	public static function lock_save( $data, $postarr ) {
		$id = (int) ( $postarr['ID'] ?? 0 );
		if ( ! $id || ! self::is_locked( $id ) || ( $data['post_type'] ?? '' ) === 'revision' ) { return $data; }
		$old = get_post( $id );
		if ( ! $old ) { return $data; }
		$new = wp_unslash( (string) $data['post_content'] );
		if ( $new === $old->post_content ) { return $data; }
		$why = self::lock_problem( $old->post_content, $new );
		self::guard_log( $id, 'post_content', $why ? 'blocked' : 'allowed', $why );
		if ( $why ) {
			$data['post_content'] = wp_slash( $old->post_content );
			$msg = 'Content not saved: “' . get_the_title( $id ) . '” is a protected HTML page and this save would break it (' . $why . '). Edit it in the Code/Text editor, or ask your developer.';
			if ( get_current_user_id() ) { set_transient( 'cb_guard_notice_' . get_current_user_id(), $msg, 300 ); }
			self::queue( $old, 'edited', [ $msg ] );
		}
		return $data;
	}

	/** Locked pages open in the plain Code/Text editor only: no visual editor, no block editor. */
	private static function editing_locked_page() {
		global $post;
		$id = $post->ID ?? (int) ( $_GET['post'] ?? $_POST['post_ID'] ?? 0 );
		return self::is_locked( $id );
	}
	public static function lock_richedit( $can )         { return self::editing_locked_page() ? false : $can; }
	public static function lock_block_editor( $use, $p ) { return ( $p && self::is_locked( $p->ID ) ) ? false : $use; }

	/** GET /lock — locked pages and their current HTML profile. */
	public static function lock_list() {
		$out = [];
		foreach ( array_keys( (array) get_option( self::OPT_LOCK, [] ) ) as $id ) {
			$p = get_post( (int) $id );
			$out[] = [ 'id' => (int) $id, 'title' => $p ? $p->post_title : '(missing)', 'link' => get_permalink( $id ), 'profile' => $p ? self::html_profile( $p->post_content ) : null ];
		}
		return $out;
	}

	/** POST /lock — body: { add: [ids], remove: [ids] } */
	public static function lock_set( WP_REST_Request $r ) {
		$l = (array) get_option( self::OPT_LOCK, [] );
		foreach ( (array) $r->get_param( 'remove' ) as $id ) { unset( $l[ (int) $id ] ); }
		foreach ( (array) $r->get_param( 'add' ) as $id ) { if ( get_post( (int) $id ) ) { $l[ (int) $id ] = 1; } }
		update_option( self::OPT_LOCK, $l, false );
		return [ 'ok' => true, 'locked' => self::lock_list() ];
	}

	/** GET /revision/{id} — the stored content of one revision of a page. Read-only. */
	public static function get_revision( WP_REST_Request $r ) {
		$x = get_post( (int) $r['id'] );
		if ( ! $x || 'revision' !== $x->post_type || 'page' !== get_post_type( $x->post_parent ) ) { return new WP_Error( 'not_found', 'Revision not found.', [ 'status' => 404 ] ); }
		$a = get_userdata( (int) $x->post_author );
		return [ 'id' => $x->ID, 'parent' => $x->post_parent, 'modified' => $x->post_modified, 'author' => $a ? $a->user_login : '(none)', 'profile' => self::html_profile( $x->post_content ), 'content' => $x->post_content ];
	}

	/* ─── purge button ─── */

	/** URL that performs a purge and comes back to where you clicked it. */
	private static function purge_url( $back = '' ) {
		return wp_nonce_url(
			add_query_arg(
				[ 'action' => 'cb_purge', 'back' => rawurlencode( $back ?: self::current_admin_url() ) ],
				admin_url( 'admin-post.php' )
			),
			'cb_purge'
		);
	}

	private static function current_admin_url() {
		$uri = $_SERVER['REQUEST_URI'] ?? ''; // phpcs:ignore
		return $uri ? admin_url( ltrim( preg_replace( '#^.*/wp-admin/#', '', sanitize_text_field( wp_unslash( $uri ) ) ), '/' ) ) : admin_url();
	}

	public static function admin_bar_button( $bar ) {
		if ( ! current_user_can( 'manage_options' ) || ! is_admin_bar_showing() ) { return; }
		$bar->add_node( [
			'id'    => 'cb-purge',
			'title' => '⟳ Purge cache',
			'href'  => self::purge_url(),
			'meta'  => [ 'title' => 'Clear every cache on this site (Claude Bridge)' ],
		] );
	}

	/** Runs the purge, stashes the result for the notice, then returns you to the page you were on. */
	public static function handle_purge_click() {
		if ( ! current_user_can( 'manage_options' ) ) { wp_die( 'Not allowed.', 403 ); }
		check_admin_referer( 'cb_purge' );

		$report = self::silently( static function () { return self::run_purge( [], [], true, true ); } );
		set_transient( 'cb_purge_result_' . get_current_user_id(), $report, 60 );

		$back = isset( $_GET['back'] ) ? rawurldecode( sanitize_text_field( wp_unslash( $_GET['back'] ) ) ) : admin_url();
		wp_safe_redirect( $back ?: admin_url() );
		exit;
	}

	/** Green "done", amber "partly done", red "failed" — with the detail underneath. */
	public static function purge_notice() {
		if ( ! current_user_can( 'manage_options' ) ) { return; }
		$key    = 'cb_purge_result_' . get_current_user_id();
		$report = get_transient( $key );
		if ( ! $report ) { return; }
		delete_transient( $key );

		$ok = $failed = [];
		foreach ( $report['ran'] as $row ) {
			if ( 'ok' === $row['status'] )          { $ok[] = $row['purger']; }
			elseif ( 'failed' === $row['status'] )  { $failed[ $row['purger'] ] = $row['error'] ?? ( isset( $row['codes'] ) ? 'HTTP ' . implode( ', ', (array) $row['codes'] ) : 'failed' ); }
		}

		// A refused proxy PURGE is the normal case on managed hosts, not a problem worth a warning.
		$problems = array_diff_key( $failed, [ 'nginx_purge_request' => 1 ] );

		$class = ! $ok ? 'notice-error' : ( $problems ? 'notice-warning' : 'notice-success' );
		$head  = ! $ok ? 'Cache purge failed — nothing could be cleared.'
			: ( $problems ? 'Cache purged, but some purgers reported a problem.' : 'Cache purged.' );
		?>
		<div class="notice <?php echo esc_attr( $class ); ?> is-dismissible">
			<p><strong>Claude Bridge:</strong> <?php echo esc_html( $head ); ?></p>
			<?php if ( $ok ) : ?>
				<p style="margin-top:-6px">Cleared: <code><?php echo implode( '</code>, <code>', array_map( 'esc_html', $ok ) ); ?></code></p>
			<?php endif; ?>
			<?php foreach ( $problems as $name => $err ) : ?>
				<p style="margin-top:-6px;color:#8a6d3b"><code><?php echo esc_html( $name ); ?></code> — <?php echo esc_html( $err ); ?></p>
			<?php endforeach; ?>
			<?php if ( isset( $failed['nginx_purge_request'] ) ) : ?>
				<p style="margin-top:-6px;color:#666">The host's proxy refused a direct purge request (<?php echo esc_html( $failed['nginx_purge_request'] ); ?>) — normal; re-saving the page clears it instead.</p>
			<?php endif; ?>
			<?php
			$v = $report['verify'] ?? [];
			$headers = array_intersect_key( $v, array_flip( [ 'x-proxy-cache', 'x-litespeed-cache', 'cf-cache-status', 'x-cache', 'x-sg-cache' ] ) );
			if ( ! empty( $v['error'] ) ) : ?>
				<p style="margin-top:-6px">Could not re-check the page: <?php echo esc_html( $v['error'] ); ?></p>
			<?php elseif ( $headers ) :
				$hit = (bool) array_filter( $headers, static function ( $h ) { return false !== stripos( $h, 'HIT' ); } ); ?>
				<p style="margin-top:-6px">
					Server now reports
					<?php foreach ( $headers as $h => $val ) { echo '<code>' . esc_html( $h . ': ' . $val ) . '</code> '; } ?>
					— <?php echo $hit ? 'still serving a cached copy, give it a moment and reload.' : 'serving a fresh copy.'; ?>
				</p>
			<?php elseif ( ! empty( $v['http'] ) ) : ?>
				<p style="margin-top:-6px">Re-checked the home page — no cache headers, so this server isn't page-caching.</p>
			<?php endif; ?>
		</div>
		<?php
	}

	/* ─── token ─── */

	public static function token() {
		$t = get_option( self::OPT_TOKEN );
		if ( ! $t ) {
			$t = wp_generate_password( 40, false, false );
			update_option( self::OPT_TOKEN, $t, false );
		}
		return $t;
	}

	/* ─── auth ─── */

	public static function auth( WP_REST_Request $req ) {
		// Accept token from header or ?token= query param
		$sent = $req->get_header( 'x-claude-token' );
		if ( ! $sent ) { $sent = $req->get_param( 'token' ); }

		if ( ! $sent || ! hash_equals( self::token(), $sent ) ) {
			return new WP_Error( 'bad_token', 'Invalid or missing Claude token.', [ 'status' => 403 ] );
		}

		self::$in_bridge = true;
		self::$note      = sanitize_textarea_field( (string) $req->get_param( 'note' ) );

		$mode = get_option( self::OPT_MODE, 'token_only' );

		if ( $mode === 'token_and_apppass' ) {
			// Also requires an administrator Application Password (HTTP Basic Auth)
			if ( ! current_user_can( 'manage_options' ) ) {
				return new WP_Error( 'forbidden', 'This site requires an administrator Application Password in addition to the token.', [ 'status' => 401 ] );
			}
		} else {
			// token_only — impersonate first admin so wp_insert_post etc. work
			if ( ! is_user_logged_in() ) {
				$admins = get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ids' ] );
				if ( $admins ) { wp_set_current_user( $admins[0] ); }
			}
		}

		return true;
	}

	/* ─── routes ─── */

	public static function routes() {
		$a = [ __CLASS__, 'auth' ];
		register_rest_route( CB_NS, '/ping',              [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'ping' ] ] );
		register_rest_route( CB_NS, '/pages',             [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'list_pages' ] ] );
		register_rest_route( CB_NS, '/page/(?P<id>\d+)', [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'get_page' ] ] );
		register_rest_route( CB_NS, '/page/create',       [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'create_page' ] ] );
		register_rest_route( CB_NS, '/page/update',       [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'update_page' ] ] );
		register_rest_route( CB_NS, '/page/upsert',       [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'upsert_page' ] ] );
		register_rest_route( CB_NS, '/posts',             [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'list_posts' ] ] );
		register_rest_route( CB_NS, '/replace',           [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'replace' ] ] );
		register_rest_route( CB_NS, '/meta',              [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'set_meta' ] ] );
		register_rest_route( CB_NS, '/media',             [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'list_media' ] ] );
		register_rest_route( CB_NS, '/media/sideload',    [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'media_sideload' ] ] );
		register_rest_route( CB_NS, '/media/upload',      [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'media_upload' ] ] );
		register_rest_route( CB_NS, '/redirects',         [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'list_redirects' ] ] );
		register_rest_route( CB_NS, '/redirects',         [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'save_redirects' ] ] );
		register_rest_route( CB_NS, '/site/404',          [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'set_404' ] ] );
		register_rest_route( CB_NS, '/elementor/templates',       [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'list_templates' ] ] );
		register_rest_route( CB_NS, '/elementor/template/upsert', [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'upsert_template' ] ] );
		register_rest_route( CB_NS, '/elementor/template/status', [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'template_status' ] ] );
		register_rest_route( CB_NS, '/elementor/conditions',      [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'set_conditions' ] ] );
		register_rest_route( CB_NS, '/plugin-settings',         [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'get_plugin_settings' ] ] );
		register_rest_route( CB_NS, '/plugin-settings',         [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'set_plugin_settings' ] ] );
		register_rest_route( CB_NS, '/plugin-settings/restore', [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'restore_plugin_settings' ] ] );
		register_rest_route( CB_NS, '/t',                 [ 'methods' => 'POST', 'permission_callback' => '__return_true', 'callback' => [ 'CB_Visits', 'ingest' ] ] );
		register_rest_route( CB_NS, '/sessions',          [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ 'CB_Visits', 'sessions' ] ] );
		register_rest_route( CB_NS, '/pageviews',         [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ 'CB_Visits', 'pageviews' ] ] );
		register_rest_route( CB_NS, '/tracking',          [ 'methods' => 'GET,POST', 'permission_callback' => $a, 'callback' => [ 'CB_Visits', 'tracking' ] ] );
		register_rest_route( CB_NS, '/changes',           [ 'methods' => 'GET,POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'changes_endpoint' ] ] );
		register_rest_route( CB_NS, '/changes/delete',    [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'changes_delete' ] ] );
		register_rest_route( CB_NS, '/gf/captcha',        [ 'methods' => 'GET,POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'gf_captcha' ] ] );
		register_rest_route( CB_NS, '/option',            [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'site_option' ] ] );
		register_rest_route( CB_NS, '/wc/products',       [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'list_products' ] ] );
		register_rest_route( CB_NS, '/entries',          [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'list_entries' ] ] );
		register_rest_route( CB_NS, '/analytics/funnel',  [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'analytics_funnel' ] ] );
		register_rest_route( CB_NS, '/cftg/entries',      [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'cftg_entries' ] ] );
		register_rest_route( CB_NS, '/purge',             [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'purge_endpoint' ] ] );
		register_rest_route( CB_NS, '/cache/flush',       [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'flush_caches' ] ] );
		register_rest_route( CB_NS, '/guard',             [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'guard_list' ] ] );
		register_rest_route( CB_NS, '/guard',             [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'guard_save' ] ] );
		register_rest_route( CB_NS, '/guard/log',         [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'guard_log_list' ] ] );
		register_rest_route( CB_NS, '/lock',              [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'lock_list' ] ] );
		register_rest_route( CB_NS, '/lock',              [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'lock_set' ] ] );
		register_rest_route( CB_NS, '/revision/(?P<id>\d+)', [ 'methods' => 'GET', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'get_revision' ] ] );
		register_rest_route( CB_NS, '/history/(?P<id>\d+)', [ 'methods' => 'GET', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'page_history' ] ] );
		register_rest_route( CB_NS, '/plugins',          [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'own_plugins' ] ] );
		register_rest_route( CB_NS, '/plugins/update',   [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'update_own_plugins' ] ] );
		register_rest_route( CB_NS, '/self-update',      [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'self_update' ] ] );
	}

	/* ─── handlers ─── */

	public static function ping() {
		return [
			'ok'      => true,
			'version' => CB_VERSION,
			'site'    => get_bloginfo( 'name' ),
			'home'    => home_url(),
			'wp'      => get_bloginfo( 'version' ),
			'mode'    => get_option( self::OPT_MODE, 'token_only' ),
			'updates' => self::update_diagnostics(),
		];
	}

	/** Why WordPress might not offer our update: is it in the list, and what hooks into that list. */
	private static function update_diagnostics() {
		global $wp_filter;
		$slug  = plugin_basename( CB_FILE );
		$t     = get_site_transient( 'update_plugins' );
		$names = static function ( $hook ) use ( $wp_filter ) {
			$out = [];
			if ( empty( $wp_filter[ $hook ] ) ) { return $out; }
			foreach ( $wp_filter[ $hook ]->callbacks as $prio => $cbs ) {
				foreach ( $cbs as $cb ) {
					$f = $cb['function'];
					$n = is_string( $f ) ? $f : ( is_array( $f ) ? ( is_object( $f[0] ) ? get_class( $f[0] ) : $f[0] ) . '::' . $f[1] : 'closure' );
					if ( $f instanceof Closure ) { $r = new ReflectionFunction( $f ); $n = 'closure@' . basename( dirname( (string) $r->getFileName() ) ) . '/' . basename( (string) $r->getFileName() ); }
					$out[] = $prio . ' ' . $n;
				}
			}
			return $out;
		};
		return [
			'in_list'      => is_object( $t ) && ! empty( $t->response[ $slug ] ),
			'listed_as'    => is_object( $t ) ? ( isset( $t->response[ $slug ] ) ? 'update' : ( isset( $t->no_update[ $slug ] ) ? 'no_update' : 'missing' ) ) : 'no list',
			'last_checked' => is_object( $t ) && ! empty( $t->last_checked ) ? gmdate( 'c', (int) $t->last_checked ) : null,
			'filters'      => array_merge( $names( 'site_transient_update_plugins' ), $names( 'pre_site_transient_update_plugins' ), $names( 'auto_update_plugin' ) ),
			'automatic_updater_disabled' => (bool) apply_filters( 'automatic_updater_disabled', defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED ),
		];
	}

	public static function list_pages() {
		$q   = new WP_Query( [ 'post_type' => 'page', 'post_status' => [ 'publish', 'draft', 'private', 'pending' ], 'posts_per_page' => 200, 'orderby' => 'title', 'order' => 'ASC' ] );
		$out = [];
		foreach ( $q->posts as $p ) {
			$out[] = [ 'id' => $p->ID, 'title' => $p->post_title, 'slug' => $p->post_name, 'status' => $p->post_status, 'parent' => $p->post_parent, 'link' => get_permalink( $p ) ];
		}
		return $out;
	}

	public static function get_page( WP_REST_Request $r ) {
		$p = get_post( (int) $r['id'] );
		if ( ! $p || $p->post_type !== 'page' ) { return new WP_Error( 'not_found', 'Page not found.', [ 'status' => 404 ] ); }
		return [ 'id' => $p->ID, 'title' => $p->post_title, 'slug' => $p->post_name, 'status' => $p->post_status, 'parent' => $p->post_parent, 'content' => $p->post_content, 'link' => get_permalink( $p ) ];
	}

	/** POST /page/create — body: { title, slug?, content|content_b64, status? } */
	public static function create_page( WP_REST_Request $r ) {
		$title  = sanitize_text_field( $r->get_param( 'title' ) );
		$slug   = sanitize_title( $r->get_param( 'slug' ) ?: $title );
		$status = self::safe_status( $r->get_param( 'status' ) );
		if ( ! $title ) { return new WP_Error( 'missing', 'title is required.', [ 'status' => 400 ] ); }
		$args = [ 'post_title' => $title, 'post_name' => $slug, 'post_content' => self::content( $r ), 'post_type' => 'page', 'post_status' => $status, 'post_author' => get_current_user_id(), 'post_parent' => (int) $r->get_param( 'parent' ) ];
		$id   = self::silently( static function () use ( $args ) { return wp_insert_post( $args, true ); } );
		if ( is_wp_error( $id ) ) { return $id; }
		return [ 'ok' => true, 'action' => 'created', 'id' => $id, 'slug' => $slug, 'status' => $status, 'edit' => admin_url( 'post.php?post=' . $id . '&action=edit' ), 'link' => get_permalink( $id ), 'purged' => self::auto_purge( $r, [ $id ] ) ];
	}

	/** POST /page/update — body: { id, content|content_b64, title?, status? } */
	public static function update_page( WP_REST_Request $r ) {
		$id = (int) $r->get_param( 'id' );
		$p  = get_post( $id );
		if ( ! $p || $p->post_type !== 'page' ) { return new WP_Error( 'not_found', 'Page not found.', [ 'status' => 404 ] ); }
		$args = [ 'ID' => $id ];
		$c = self::content( $r, self::is_locked( $id ) );
		// wp_update_post unslashes: a locked page's raw HTML/JS must keep its backslashes.
		if ( $c !== '' )                         { $args['post_content'] = self::is_locked( $id ) ? wp_slash( $c ) : $c; }
		if ( $r->get_param( 'title' ) )          { $args['post_title']  = sanitize_text_field( $r->get_param( 'title' ) ); }
		if ( $r->get_param( 'status' ) )         { $args['post_status'] = self::safe_status( $r->get_param( 'status' ) ); }
		if ( $r->get_param( 'slug' ) )            { $args['post_name']   = sanitize_title( $r->get_param( 'slug' ) ); }
		if ( null !== $r->get_param( 'parent' ) ) { $args['post_parent'] = (int) $r->get_param( 'parent' ); }
		$res = self::silently( static function () use ( $args ) { return wp_update_post( $args, true ); } );
		if ( is_wp_error( $res ) ) { return $res; }
		return [ 'ok' => true, 'action' => 'updated', 'id' => $id, 'title' => get_the_title( $id ), 'status' => get_post_status( $id ), 'parent' => wp_get_post_parent_id( $id ), 'link' => get_permalink( $id ), 'purged' => self::auto_purge( $r, [ $id ] ) ];
	}

	/** POST /page/upsert — body: { title, slug, content|content_b64, status? } — create if slug missing, update if exists */
	public static function upsert_page( WP_REST_Request $r ) {
		$title    = sanitize_text_field( $r->get_param( 'title' ) );
		$slug     = sanitize_title( $r->get_param( 'slug' ) ?: $title );
		$status   = self::safe_status( $r->get_param( 'status' ) );
		if ( ! $title ) { return new WP_Error( 'missing', 'title is required.', [ 'status' => 400 ] ); }
		$existing = get_page_by_path( $slug, OBJECT, 'page' );
		$c        = self::content( $r, $existing && self::is_locked( $existing->ID ) );
		if ( $existing ) {
			$args = [ 'ID' => $existing->ID, 'post_title' => $title, 'post_content' => self::is_locked( $existing->ID ) ? wp_slash( $c ) : $c, 'post_status' => $status ];
			self::silently( static function () use ( $args ) { return wp_update_post( $args ); } );
			return [ 'ok' => true, 'action' => 'updated', 'id' => $existing->ID, 'slug' => $slug, 'status' => $status, 'edit' => admin_url( 'post.php?post=' . $existing->ID . '&action=edit' ), 'link' => get_permalink( $existing->ID ), 'purged' => self::auto_purge( $r, [ $existing->ID ] ) ];
		}
		$args = [ 'post_title' => $title, 'post_name' => $slug, 'post_content' => $c, 'post_type' => 'page', 'post_status' => $status, 'post_author' => get_current_user_id() ];
		$id   = self::silently( static function () use ( $args ) { return wp_insert_post( $args, true ); } );
		if ( is_wp_error( $id ) ) { return $id; }
		return [ 'ok' => true, 'action' => 'created', 'id' => $id, 'slug' => $slug, 'status' => $status, 'edit' => admin_url( 'post.php?post=' . $id . '&action=edit' ), 'link' => get_permalink( $id ), 'purged' => self::auto_purge( $r, [ $id ] ) ];
	}

	public static function list_posts( WP_REST_Request $r ) {
		$q = new WP_Query( [ 'post_type' => $r->get_param( 'type' ) ?: [ 'page', 'post', 'elementor_library' ], 'post_status' => [ 'publish', 'draft', 'private', 'pending' ], 'posts_per_page' => (int) ( $r->get_param( 'limit' ) ?: 100 ), 's' => $r->get_param( 'search' ) ?: '', 'orderby' => 'ID', 'order' => 'ASC' ] );
		$out = [];
		foreach ( $q->posts as $p ) {
			$out[] = [ 'id' => $p->ID, 'title' => $p->post_title, 'type' => $p->post_type, 'status' => $p->post_status, 'slug' => $p->post_name, 'link' => get_permalink( $p ) ];
		}
		return $out;
	}

	/** POST /replace — body: { ids:[12,34], pairs:{"old":"new"}, dry_run?:true } */
	public static function replace( WP_REST_Request $r ) {
		$ids   = (array) $r->get_param( 'ids' );
		$pairs = (array) $r->get_param( 'pairs' );
		$dry   = (bool)  $r->get_param( 'dry_run' );
		if ( ! $ids )   { return new WP_Error( 'no_ids',   'Provide ids[] — this endpoint never runs site-wide.', [ 'status' => 400 ] ); }
		if ( ! $pairs ) { return new WP_Error( 'no_pairs', 'Provide pairs{search:replace}.', [ 'status' => 400 ] ); }
		$report = [];
		foreach ( $ids as $id ) {
			$id  = (int) $id;
			$p   = get_post( $id );
			if ( ! $p ) { continue; }
			$hits  = 0;
			$new_c = $p->post_content;
			foreach ( $pairs as $s => $rep ) { $n = 0; $new_c = str_ireplace( $s, $rep, $new_c, $n ); $hits += $n; }
			if ( ! $dry && $new_c !== $p->post_content ) { wp_update_post( [ 'ID' => $id, 'post_content' => $new_c ] ); }
			foreach ( get_post_meta( $id ) as $key => $vals ) {
				$val   = maybe_unserialize( $vals[0] );
				if ( ! is_string( $val ) ) { continue; }
				$new_v = $val;
				foreach ( $pairs as $s => $rep ) { $n = 0; $new_v = str_ireplace( $s, $rep, $new_v, $n ); $hits += $n; }
				if ( ! $dry && $new_v !== $val ) { update_post_meta( $id, $key, wp_slash( $new_v ) ); }
			}
			if ( ! $dry && $hits ) {
				$pairs_txt = [];
				foreach ( $pairs as $s => $rep ) { $pairs_txt[] = '"' . self::clip( $s, 60 ) . '" → "' . self::clip( $rep, 60 ) . '"'; }
				self::queue( $p, 'edited', [ 'Replaced ' . implode( ', ', $pairs_txt ) . " ({$hits}×)" ] );
			}
			$report[] = [ 'id' => $id, 'title' => $p->post_title, 'replacements' => $hits ];
		}
		$changed = array_values( array_map( static function ( $row ) { return (int) $row['id']; }, array_filter( $report, static function ( $row ) { return $row['replacements'] > 0; } ) ) );
		$out     = [ 'ok' => true, 'dry_run' => $dry, 'results' => $report ];
		// Meta replacements fire no save hooks, so touch the posts to clear host caches.
		if ( ! $dry && $changed ) { $out['purged'] = self::auto_purge( $r, $changed, true ); }
		return $out;
	}

	/** POST /meta — body: { id, key, value? } — omit value to read */
	public static function set_meta( WP_REST_Request $r ) {
		$id  = (int)    $r->get_param( 'id' );
		$key = (string) $r->get_param( 'key' );
		if ( ! get_post( $id ) || ! $key ) { return new WP_Error( 'bad', 'id and key required.', [ 'status' => 400 ] ); }
		if ( $r->get_param( 'value' ) === null ) { return [ 'id' => $id, 'key' => $key, 'value' => get_post_meta( $id, $key, true ) ]; }
		$val = $r->get_param( 'value' );
		update_post_meta( $id, $key, is_string( $val ) ? wp_slash( $val ) : $val );
		self::queue( get_post( $id ), 'edited', [ $key === '_elementor_data' ? 'Elementor layout updated' : "Updated field “{$key}”" ] );
		// Stale per-post Elementor CSS is its own bug — drop it before purging the page.
		if ( '_elementor_data' === $key ) { delete_post_meta( $id, '_elementor_css' ); }
		// Meta writes fire no save hooks, so the host cache only clears if we touch the post.
		return [ 'ok' => true, 'id' => $id, 'key' => $key, 'purged' => self::auto_purge( $r, [ $id ], true ) ];
	}

	/* ─── redirects ─── */

	const OPT_REDIRECTS = 'claude_bridge_redirects';

	private static function norm_path( $url ) {
		$path = '/' . ltrim( strtolower( rawurldecode( (string) wp_parse_url( $url, PHP_URL_PATH ) ) ), '/' );
		return $path === '/' ? '/' : trailingslashit( $path );
	}

	/** GET /redirects */
	public static function list_redirects() {
		$out = [];
		foreach ( (array) get_option( self::OPT_REDIRECTS, [] ) as $from => $r ) { $out[] = [ 'from' => $from, 'to' => $r['to'], 'code' => $r['code'] ]; }
		return $out;
	}

	/** POST /redirects — body: { add:[{from,to,code?}], remove:[from,…] } — 301 by default */
	public static function save_redirects( WP_REST_Request $r ) {
		$all = (array) get_option( self::OPT_REDIRECTS, [] );
		foreach ( (array) $r->get_param( 'remove' ) as $from ) { unset( $all[ self::norm_path( $from ) ] ); }
		foreach ( (array) $r->get_param( 'add' ) as $row ) {
			$from = self::norm_path( $row['from'] ?? '' );
			$to   = trim( (string) ( $row['to'] ?? '' ) );
			$code = (int) ( $row['code'] ?? 301 );
			if ( ! in_array( $code, [ 301, 302, 307, 308 ], true ) ) { $code = 301; }
			if ( $from === '/' || $to === '' ) { return new WP_Error( 'bad', 'Each redirect needs a non-root from and a to.', [ 'status' => 400 ] ); }
			if ( ! preg_match( '#^https?://#', $to ) && self::norm_path( $to ) === $from ) { return new WP_Error( 'loop', "Redirect {$from} points to itself.", [ 'status' => 400 ] ); }
			$all[ $from ] = [ 'to' => $to, 'code' => $code ];
		}
		update_option( self::OPT_REDIRECTS, $all, true );
		return [ 'ok' => true, 'count' => count( $all ), 'redirects' => self::list_redirects() ];
	}

	/** Serve stored redirects before WordPress renders anything (works even if a page still exists at the old URL). */
	public static function do_redirects() {
		$all = get_option( self::OPT_REDIRECTS, [] );
		if ( ! $all || is_admin() ) { return; }
		$k = self::norm_path( $_SERVER['REQUEST_URI'] ?? '/' ); // phpcs:ignore
		if ( empty( $all[ $k ] ) ) { return; }
		$to = $all[ $k ]['to'];
		if ( ! preg_match( '#^https?://#', $to ) ) { $to = home_url( $to ); }
		nocache_headers();
		wp_redirect( $to, (int) $all[ $k ]['code'], 'Claude Bridge' ); // phpcs:ignore
		exit;
	}

	/* ─── custom 404 + cache flush ─── */

	const OPT_404 = 'claude_bridge_404_page';

	/** POST /site/404 — body: { id } (0 to disable). Renders that Elementor page for every 404 (status stays 404). */
	public static function set_404( WP_REST_Request $r ) {
		$id = (int) $r->get_param( 'id' );
		if ( $id && ! get_post( $id ) ) { return new WP_Error( 'not_found', 'Page not found.', [ 'status' => 404 ] ); }
		update_option( self::OPT_404, $id, true );
		return [ 'ok' => true, 'page_404' => $id ];
	}

	public static function render_404() {
		$id = (int) get_option( self::OPT_404 );
		if ( ! $id || ! is_404() || ! class_exists( '\Elementor\Plugin' ) ) { return; }
		$html = \Elementor\Plugin::$instance->frontend->get_builder_content_for_display( $id, true );
		if ( ! $html ) { return; }
		status_header( 404 );
		nocache_headers();
		?><!DOCTYPE html>
<html <?php language_attributes(); ?>><head><meta charset="<?php bloginfo( 'charset' ); ?>"><meta name="viewport" content="width=device-width, initial-scale=1"><?php wp_head(); ?></head>
<body <?php body_class( 'elementor-template-canvas' ); ?>><?php echo $html; // phpcs:ignore ?><?php wp_footer(); ?></body></html><?php
		exit;
	}


	/* ─── Elementor Theme Builder ─── */

	/** Theme Builder work needs Elementor Pro; without it every endpoint here is a clean 400. */
	private static function require_pro() {
		if ( ! class_exists( '\ElementorPro\Modules\ThemeBuilder\Module' ) ) {
			return new WP_Error( 'elementor_pro_missing', 'Elementor Pro is not active on this site.', [ 'status' => 400, 'error' => 'elementor_pro_missing' ] );
		}
		return true;
	}

	private static function theme_builder() {
		return \ElementorPro\Modules\ThemeBuilder\Module::instance();
	}

	private static function template_row( WP_Post $p ) {
		return [
			'id'         => $p->ID,
			'title'      => $p->post_title,
			'slug'       => $p->post_name,
			'status'     => $p->post_status,
			'type'       => get_post_meta( $p->ID, '_elementor_template_type', true ),
			'conditions' => (array) get_post_meta( $p->ID, '_elementor_conditions', true ),
			'modified'   => $p->post_modified_gmt,
		];
	}

	/** GET /elementor/templates — every template, any status. */
	public static function list_templates() {
		$pro = self::require_pro();
		if ( is_wp_error( $pro ) ) { return $pro; }
		$posts = get_posts( [
			'post_type'   => 'elementor_library',
			'post_status' => 'any',
			'numberposts' => 200,
			'orderby'     => 'modified',
			'order'       => 'DESC',
		] );
		return array_map( [ __CLASS__, 'template_row' ], $posts );
	}

	/**
	 * "include/product_archive/shop_page" → the array shape Elementor Pro stores.
	 * Elementor's own format is type/name/sub_name/sub_id joined by slashes.
	 */
	private static function parse_condition( $str ) {
		$parts = array_values( array_filter( explode( '/', trim( (string) $str ) ) ) );
		if ( ! $parts ) { return null; }
		$type = in_array( $parts[0], [ 'include', 'exclude' ], true ) ? array_shift( $parts ) : 'include';
		return array_filter( [
			'type'     => $type,
			'name'     => $parts[0] ?? 'general',
			'sub_name' => $parts[1] ?? '',
			'sub_id'   => isset( $parts[2] ) ? (int) $parts[2] : '',
		], static function ( $v ) { return '' !== $v; } );
	}

	/** Save conditions through Elementor Pro so its cache updates, not just the meta row. */
	private static function apply_conditions( $id, array $conditions ) {
		$parsed = array_values( array_filter( array_map( [ __CLASS__, 'parse_condition' ], $conditions ) ) );
		$manager = self::theme_builder()->get_conditions_manager();
		$manager->save_conditions( $id, $parsed );
		if ( method_exists( $manager, 'get_cache' ) ) { $manager->get_cache()->regenerate(); }
		return (array) get_post_meta( $id, '_elementor_conditions', true );
	}

	/**
	 * Elementor's clear_cache() deletes all generated CSS files, and they only come back when a page
	 * is rendered. Anyone loading a page in between gets a 404 for the header and footer styles.
	 * Leave the files on disk: clear_cache() still drops the records that say they are current, so the
	 * next render writes fresh CSS over the same file name. Any other file deletion is untouched.
	 */
	public static function keep_elementor_css( $file ) {
		if ( ! is_string( $file ) || '.css' !== substr( $file, -4 ) ) { return $file; }
		$path = str_replace( '\\', '/', $file );
		if ( false === strpos( $path, '/elementor/css/' ) ) { return $file; }
		foreach ( debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 8 ) as $f ) { // phpcs:ignore
			if ( 'clear_cache' === $f['function'] && 0 === strpos( $f['class'] ?? '', 'Elementor\\' ) ) { return ''; }
		}
		return $file;
	}

	/** Drop generated CSS for one template so the new layout actually renders. */
	private static function clear_template_css( $id ) {
		delete_post_meta( $id, '_elementor_css' );
		if ( class_exists( '\Elementor\Plugin' ) ) {
			$fm = \Elementor\Plugin::$instance->files_manager ?? null;
			if ( $fm && method_exists( $fm, 'clear_cache' ) ) { $fm->clear_cache(); }
		}
	}

	/** POST /elementor/template/upsert — body: { id?, title, type, status?, data_b64, page_settings?, conditions?, note? } */
	public static function upsert_template( WP_REST_Request $r ) {
		$pro = self::require_pro();
		if ( is_wp_error( $pro ) ) { return $pro; }

		$id    = (int) $r->get_param( 'id' );
		$title = sanitize_text_field( (string) $r->get_param( 'title' ) );
		$type  = sanitize_key( str_replace( '-', '_', (string) $r->get_param( 'type' ) ) );
		$type  = str_replace( '_', '-', $type ); // Elementor uses hyphens: product-archive, single-post, error-404
		if ( ! $type ) { return new WP_Error( 'missing', 'type is required.', [ 'status' => 400 ] ); }
		if ( ! $id && ! $title ) { return new WP_Error( 'missing', 'title is required when creating.', [ 'status' => 400 ] ); }

		$existing = $id ? get_post( $id ) : null;
		if ( $id && ( ! $existing || 'elementor_library' !== $existing->post_type ) ) {
			return new WP_Error( 'not_found', 'Template not found.', [ 'status' => 404 ] );
		}

		// Snapshot before touching anything, so the caller can roll back.
		$previous = $existing ? [
			'data'       => (string) get_post_meta( $id, '_elementor_data', true ),
			'conditions' => (array) get_post_meta( $id, '_elementor_conditions', true ),
			'status'     => $existing->post_status,
			'title'      => $existing->post_title,
		] : null;

		// Validate the payload before creating anything, so bad input leaves no orphan template.
		$b64  = (string) $r->get_param( 'data_b64' );
		$json = null;
		if ( '' !== $b64 ) {
			$json = base64_decode( $b64, true );
			if ( false === $json )                      { return new WP_Error( 'bad_data', 'data_b64 is not valid base64.', [ 'status' => 400 ] ); }
			if ( null === json_decode( $json, true ) )  { return new WP_Error( 'bad_data', 'data_b64 does not decode to valid JSON.', [ 'status' => 400 ] ); }
		}

		$status = $r->get_param( 'status' ) ? self::safe_status( $r->get_param( 'status' ) ) : ( $existing->post_status ?? 'publish' );
		$args   = [ 'post_type' => 'elementor_library', 'post_status' => $status ];
		if ( $title )    { $args['post_title'] = $title; }
		if ( $existing ) { $args['ID'] = $id; } else { $args['post_author'] = get_current_user_id(); }

		$saved = self::silently( static function () use ( $args, $existing ) {
			return $existing ? wp_update_post( $args, true ) : wp_insert_post( $args, true );
		} );
		if ( is_wp_error( $saved ) ) { return $saved; }
		$id = $existing ? $id : (int) $saved;

		// _elementor_data holds raw JSON with <script>/<style> inside HTML widgets — it must
		// not go through kses, only wp_slash so WP doesn't eat the backslashes.
		if ( null !== $json ) { update_metadata( 'post', $id, '_elementor_data', wp_slash( $json ) ); }

		$settings = $r->get_param( 'page_settings' );
		if ( is_array( $settings ) ) { update_post_meta( $id, '_elementor_page_settings', $settings ); }

		update_post_meta( $id, '_elementor_template_type', $type );
		update_post_meta( $id, '_elementor_edit_mode', 'builder' );
		if ( defined( 'ELEMENTOR_VERSION' ) ) { update_post_meta( $id, '_elementor_version', ELEMENTOR_VERSION ); }

		// Elementor's library and Theme Builder list templates by this taxonomy, not the meta.
		wp_set_object_terms( $id, $type, 'elementor_library_type' );

		$out = [ 'ok' => true, 'action' => $existing ? 'updated' : 'created', 'id' => $id, 'type' => $type, 'status' => get_post_status( $id ) ];

		$conditions = $r->get_param( 'conditions' );
		if ( is_array( $conditions ) ) {
			try {
				$out['conditions'] = self::apply_conditions( $id, $conditions );
			} catch ( \Throwable $e ) {
				$out['conditions_error'] = $e->getMessage();
			}
		}

		self::clear_template_css( $id );
		self::queue( get_post( $id ), $existing ? 'edited' : 'created', [ ucfirst( $type ) . ' template ' . ( $existing ? 'updated' : 'created' ) ] );

		$out['edit']     = admin_url( 'post.php?post=' . $id . '&action=elementor' );
		$out['previous'] = $previous;
		$out['purged']   = self::auto_purge( $r, [ $id ], true );
		return $out;
	}

	/** POST /elementor/template/status — body: { id, status, note? } */
	public static function template_status( WP_REST_Request $r ) {
		$pro = self::require_pro();
		if ( is_wp_error( $pro ) ) { return $pro; }

		$id = (int) $r->get_param( 'id' );
		$p  = get_post( $id );
		if ( ! $p || 'elementor_library' !== $p->post_type ) { return new WP_Error( 'not_found', 'Template not found.', [ 'status' => 404 ] ); }

		$was    = $p->post_status;
		$status = self::safe_status( $r->get_param( 'status' ) );
		$res    = self::silently( static function () use ( $id, $status ) { return wp_update_post( [ 'ID' => $id, 'post_status' => $status ], true ); } );
		if ( is_wp_error( $res ) ) { return $res; }

		$out = [ 'ok' => true, 'id' => $id, 'was' => $was, 'status' => get_post_status( $id ) ];

		// Conditions are cached per published template, so the cache must be rebuilt.
		try {
			$manager = self::theme_builder()->get_conditions_manager();
			if ( method_exists( $manager, 'get_cache' ) ) { $manager->get_cache()->regenerate(); }
		} catch ( \Throwable $e ) {
			$out['cache_error'] = $e->getMessage();
		}

		self::queue( get_post( $id ), 'edited', [ "Template status: {$was} → {$status}" ] );
		$out['purged'] = self::auto_purge( $r, [ $id ], true );
		return $out;
	}

	/** POST /elementor/conditions — body: { id, conditions:[], note? } */
	public static function set_conditions( WP_REST_Request $r ) {
		$pro = self::require_pro();
		if ( is_wp_error( $pro ) ) { return $pro; }

		$id = (int) $r->get_param( 'id' );
		$p  = get_post( $id );
		if ( ! $p || 'elementor_library' !== $p->post_type ) { return new WP_Error( 'not_found', 'Template not found.', [ 'status' => 404 ] ); }

		$conditions = $r->get_param( 'conditions' );
		if ( ! is_array( $conditions ) ) { return new WP_Error( 'missing', 'conditions must be an array of strings.', [ 'status' => 400 ] ); }

		$previous = (array) get_post_meta( $id, '_elementor_conditions', true );
		try {
			$now = self::apply_conditions( $id, $conditions );
		} catch ( \Throwable $e ) {
			return new WP_Error( 'conditions_failed', $e->getMessage(), [ 'status' => 500 ] );
		}

		self::clear_template_css( $id );
		self::queue( $p, 'edited', [ 'Display conditions: ' . ( $now ? implode( ', ', $now ) : 'none' ) ] );
		return [ 'ok' => true, 'id' => $id, 'previous' => $previous, 'conditions' => $now, 'purged' => self::auto_purge( $r, [ $id ], true ) ];
	}

	/* ─── site options (allowlisted) + WooCommerce reads ─── */

	const OPTION_ALLOWLIST = [
		'show_on_front', 'page_on_front', 'page_for_posts',
		'woocommerce_shop_page_id', 'woocommerce_cart_page_id',
		'woocommerce_checkout_page_id', 'woocommerce_myaccount_page_id',
	];

	/** POST /option — body: { key, value? } — read when value is omitted. Allowlisted keys only. */
	/* ─── Change history: one log per site that every plugin's analytics and every Claude chat share ───
	   Stored in the option cb_change_log. Plugins read it with cb_get_changes(), write with cb_log_change(); Claude
	   chats use GET/POST /changes. Entry: id, date (Y-m-d H:i), form ('' = whole site), type (form|landing|website),
	   title, before, after, details, pages[], source (claude|auto|manual|import), added_by. */
	const CHANGE_TYPES = [ 'form', 'landing', 'website' ];
	/* Work log (for billing): work = page | form | site, items = names of the pages / forms, billed = '' (not yet),
	   a date (billed that day) or 'skip' (not billable). Pages published for the first time are logged automatically. */
	const WORK_KINDS = [ 'page', 'form', 'site' ];

	public static function log_new_page( $new, $old, $post ) {
		if ( 'publish' !== $new || 'publish' === $old || ! $post || 'page' !== $post->post_type ) { return; }
		if ( wp_is_post_revision( $post ) || get_post_meta( $post->ID, '_cb_work_logged', true ) ) { return; }
		update_post_meta( $post->ID, '_cb_work_logged', current_time( 'mysql' ) );
		$title = trim( wp_strip_all_tags( get_the_title( $post ) ) );
		$path  = wp_parse_url( get_permalink( $post ), PHP_URL_PATH ) ?: '/';
		self::change_add( [ [
			'type'  => 'landing', 'title' => 'New page published: ' . ( '' !== $title ? $title : $path ),
			'pages' => [ $path ], 'source' => 'auto', 'work' => 'page', 'items' => [ '' !== $title ? $title : $path ],
			'details' => 'Recorded automatically when the page was first published.',
		] ] );
	}


	public static function change_clean( array $e ) {
		$t = static function ( $v, $n ) { return mb_substr( trim( wp_strip_all_tags( (string) $v ) ), 0, $n ); };
		$date = (string) ( $e['date'] ?? '' );
		$ts   = $date ? strtotime( $date ) : current_time( 'timestamp' );
		if ( ! $ts ) { return new WP_Error( 'bad_date', 'date must be like 2026-12-04 or 2026-12-04 14:30' ); }
		$title = $t( $e['title'] ?? '', 200 );
		if ( '' === $title ) { return new WP_Error( 'no_title', 'title is required' ); }
		$type = in_array( $e['type'] ?? '', self::CHANGE_TYPES, true ) ? $e['type'] : ( ( $e['type'] ?? '' ) === 'landing page' ? 'landing' : 'website' );
		$pages = array_slice( array_values( array_filter( array_map( static function ( $p ) use ( $t ) { return $t( $p, 300 ); }, (array) ( $e['pages'] ?? [] ) ) ) ), 0, 20 );
		return [
			'id'       => preg_match( '/^[a-f0-9]{12}$/', (string) ( $e['id'] ?? '' ) ) ? $e['id'] : substr( md5( wp_generate_uuid4() ), 0, 12 ),
			'date'     => gmdate( 'Y-m-d H:i', $ts ),
			'form'     => sanitize_key( $e['form'] ?? '' ),
			'type'     => $type,
			'title'    => $title,
			'before'   => $t( $e['before'] ?? '', 4000 ),
			'after'    => $t( $e['after'] ?? '', 4000 ),
			'details'  => $t( $e['details'] ?? '', 4000 ),
			'pages'    => $pages,
			'source'   => in_array( $e['source'] ?? '', [ 'claude', 'auto', 'manual', 'import' ], true ) ? $e['source'] : 'manual',
			'added_by' => $t( $e['added_by'] ?? '', 80 ),
			'work'     => in_array( $e['work'] ?? '', self::WORK_KINDS, true ) ? $e['work'] : '',
			'items'    => array_slice( array_values( array_filter( array_map( static function ( $p ) use ( $t ) { return $t( $p, 120 ); }, (array) ( $e['items'] ?? [] ) ) ) ), 0, 60 ),
			'billed'   => preg_match( '/^(\d{4}-\d{2}-\d{2}|skip)$/', (string) ( $e['billed'] ?? '' ) ) ? $e['billed'] : '',
		];
	}

	/** Add (or replace by id) entries. Skips duplicates of the same day + title + form. Returns the stored entries. */
	public static function change_add( array $items ) {
		$log = get_option( 'cb_change_log', [] );
		if ( ! is_array( $log ) ) { $log = []; }
		$out = [];
		foreach ( $items as $e ) {
			$c = self::change_clean( (array) $e );
			if ( is_wp_error( $c ) ) { return $c; }
			$dup = false;
			foreach ( $log as $i => $x ) {
				if ( $x['id'] === $c['id'] ) { $log[ $i ] = $c; $dup = true; break; }
				if ( substr( $x['date'], 0, 10 ) === substr( $c['date'], 0, 10 ) && strtolower( $x['title'] ) === strtolower( $c['title'] ) && $x['form'] === $c['form'] ) { $dup = true; $c = $x; break; }
			}
			if ( ! $dup ) { $log[] = $c; }
			$out[] = $c;
		}
		usort( $log, static function ( $a, $b ) { return strcmp( $b['date'], $a['date'] ); } );
		update_option( 'cb_change_log', array_slice( $log, 0, 3000 ), false );
		return $out;
	}

	/** Entries, newest first. $args: form (also returns whole-site entries), type, from, to (Y-m-d). */
	public static function change_list( array $args = [] ) {
		$log  = get_option( 'cb_change_log', [] );
		$form = sanitize_key( $args['form'] ?? '' );
		return array_values( array_filter( is_array( $log ) ? $log : [], static function ( $x ) use ( $args, $form ) {
			if ( $form && $x['form'] && $x['form'] !== $form ) { return false; }
			if ( ! empty( $args['type'] ) && $x['type'] !== $args['type'] ) { return false; }
			if ( ! empty( $args['from'] ) && substr( $x['date'], 0, 10 ) < $args['from'] ) { return false; }
			if ( ! empty( $args['to'] ) && substr( $x['date'], 0, 10 ) > $args['to'] ) { return false; }
			return true;
		} ) );
	}

	/** GET /changes?form=&type=&from=&to=  ·  POST /changes { entry } or { items: [entries] } */
	public static function changes_endpoint( WP_REST_Request $r ) {
		if ( 'POST' === $r->get_method() ) {
			$items = $r->get_param( 'items' );
			$items = is_array( $items ) ? array_slice( $items, 0, 500 ) : [ $r->get_params() ];
			$res   = self::change_add( $items );
			return is_wp_error( $res ) ? $res : [ 'ok' => true, 'saved' => $res, 'total' => count( (array) get_option( 'cb_change_log', [] ) ) ];
		}
		return [ 'ok' => true, 'changes' => self::change_list( [ 'form' => $r->get_param( 'form' ), 'type' => $r->get_param( 'type' ), 'from' => $r->get_param( 'from' ), 'to' => $r->get_param( 'to' ) ] ) ];
	}

	/** POST /changes/delete { id } */
	public static function changes_delete( WP_REST_Request $r ) {
		$id  = (string) $r->get_param( 'id' );
		$log = (array) get_option( 'cb_change_log', [] );
		$new = array_values( array_filter( $log, static function ( $x ) use ( $id ) { return ( $x['id'] ?? '' ) !== $id; } ) );
		if ( count( $new ) === count( $log ) ) { return new WP_Error( 'not_found', 'No change with that id', [ 'status' => 404 ] ); }
		update_option( 'cb_change_log', $new, false );
		return [ 'ok' => true, 'deleted' => $id ];
	}

	/** Gravity Forms forms listed in cb_gf_skip_captcha: drop the reCAPTCHA field, turn on the honeypot. */
	public static function gf_skip_captcha( $form ) {
		if ( ! is_array( $form ) || empty( $form['id'] ) || empty( $form['fields'] ) ) { return $form; }
		$skip = array_map( 'intval', (array) get_option( 'cb_gf_skip_captcha', [] ) );
		if ( ! in_array( (int) $form['id'], $skip, true ) ) { return $form; }
		$form['fields'] = array_values( array_filter( $form['fields'], static function ( $f ) {
			return ( is_object( $f ) ? $f->type : ( $f['type'] ?? '' ) ) !== 'captcha';
		} ) );
		$form['enableHoneypot'] = true;
		return $form;
	}

	/** GET /gf/captcha — forms with a reCAPTCHA field and whether it is skipped. POST { skip: [form ids] } replaces the list ([] = off). */
	public static function gf_captcha( WP_REST_Request $r ) {
		if ( ! class_exists( 'GFAPI' ) ) { return new WP_Error( 'no_gf', 'Gravity Forms is not active.', [ 'status' => 404 ] ); }
		if ( 'POST' === $r->get_method() ) {
			$skip = $r->get_param( 'skip' );
			if ( ! is_array( $skip ) ) { return new WP_Error( 'bad', 'skip must be a list of form IDs.', [ 'status' => 400 ] ); }
			$was = (array) get_option( 'cb_gf_skip_captcha', [] );
			update_option( 'cb_gf_skip_captcha', array_values( array_unique( array_filter( array_map( 'intval', $skip ) ) ) ), false );
			self::auto_purge( $r, [], false );
			$res = self::gf_captcha( new WP_REST_Request( 'GET' ) );
			$res['was'] = $was;
			return $res;
		}
		$skip = array_map( 'intval', (array) get_option( 'cb_gf_skip_captcha', [] ) );
		$out  = [];
		foreach ( GFAPI::get_forms( true, false ) as $f ) {
			$has = false;
			foreach ( (array) $f['fields'] as $fld ) { if ( 'captcha' === ( is_object( $fld ) ? $fld->type : ( $fld['type'] ?? '' ) ) ) { $has = true; } }
			if ( $has || in_array( (int) $f['id'], $skip, true ) ) {
				$out[] = [ 'id' => (int) $f['id'], 'title' => $f['title'], 'has_captcha' => $has, 'skipped' => in_array( (int) $f['id'], $skip, true ), 'honeypot_in_form' => ! empty( $f['enableHoneypot'] ) ];
			}
		}
		return [ 'ok' => true, 'skip' => $skip, 'forms' => $out ];
	}

	public static function site_option( WP_REST_Request $r ) {
		$key = (string) $r->get_param( 'key' );
		if ( ! in_array( $key, self::OPTION_ALLOWLIST, true ) ) {
			return new WP_Error( 'forbidden', 'That option is not allowed. Allowed: ' . implode( ', ', self::OPTION_ALLOWLIST ), [ 'status' => 403 ] );
		}
		if ( null === $r->get_param( 'value' ) ) { return [ 'key' => $key, 'value' => get_option( $key ) ]; }

		$value = $r->get_param( 'value' );
		$value = is_numeric( $value ) ? (int) $value : sanitize_text_field( (string) $value );
		$was   = get_option( $key );
		update_option( $key, $value );
		return [ 'ok' => true, 'key' => $key, 'was' => $was, 'value' => get_option( $key ), 'purged' => self::auto_purge( $r, [], false ) ];
	}

	/** GET /wc/products — read-only product data for designing templates. Never writes. */
	public static function list_products( WP_REST_Request $r ) {
		if ( ! function_exists( 'wc_get_products' ) ) {
			return new WP_Error( 'woocommerce_missing', 'WooCommerce is not active on this site.', [ 'status' => 400, 'error' => 'woocommerce_missing' ] );
		}
		$products = wc_get_products( [
			'limit'   => min( 100, (int) ( $r->get_param( 'limit' ) ?: 20 ) ),
			'status'  => [ 'publish', 'draft', 'private' ],
			'search'  => (string) $r->get_param( 'search' ),
			'orderby' => 'date',
			'order'   => 'DESC',
		] );

		$out = [];
		foreach ( $products as $p ) {
			$row = [
				'id'                => $p->get_id(),
				'name'              => $p->get_name(),
				'slug'              => $p->get_slug(),
				'status'            => $p->get_status(),
				'type'              => $p->get_type(),
				'virtual'           => $p->is_virtual(),
				'downloadable'      => $p->is_downloadable(),
				'regular_price'     => $p->get_regular_price(),
				'sale_price'        => $p->get_sale_price(),
				'price'             => $p->get_price(),
				'short_description' => wp_strip_all_tags( (string) $p->get_short_description() ),
				'categories'        => wp_get_post_terms( $p->get_id(), 'product_cat', [ 'fields' => 'names' ] ),
				'image'             => wp_get_attachment_url( $p->get_image_id() ) ?: '',
				'gallery_count'     => count( $p->get_gallery_image_ids() ),
				'permalink'         => get_permalink( $p->get_id() ),
				'attributes'        => [],
			];

			foreach ( $p->get_attributes() as $name => $attr ) {
				$row['attributes'][] = [
					'name'    => is_object( $attr ) && method_exists( $attr, 'get_name' ) ? $attr->get_name() : (string) $name,
					'options' => is_object( $attr ) && method_exists( $attr, 'get_slugs' ) ? $attr->get_slugs() : [],
				];
			}

			if ( $p->is_type( 'variable' ) && method_exists( $p, 'get_available_variations' ) ) {
				$row['variations'] = array_map( static function ( $v ) {
					return [ 'id' => $v['variation_id'], 'attributes' => $v['attributes'], 'price' => $v['display_price'] ?? null ];
				}, (array) $p->get_available_variations() );
			}

			// WooCommerce Product Add-ons, when present — fields a product template may need to render.
			if ( class_exists( 'WC_Product_Addons_Helper' ) && method_exists( 'WC_Product_Addons_Helper', 'get_product_addons' ) ) {
				$addons = WC_Product_Addons_Helper::get_product_addons( $p->get_id() );
				if ( $addons ) {
					$row['addons'] = array_map( static function ( $a ) {
						return [ 'name' => $a['name'] ?? '', 'type' => $a['type'] ?? '', 'required' => ! empty( $a['required'] ), 'options' => count( (array) ( $a['options'] ?? [] ) ) ];
					}, (array) $addons );
				}
			}

			$out[] = $row;
		}
		return $out;
	}

	/* ─── analytics (read-only, aggregated on the site, no customer data) ─── */

	/**
	 * The three form plugins, each with its own tables and naming. A site normally runs one.
	 *  event    — column holding the event name
	 *  done     — event name(s) meaning the form was submitted
	 *  step     — column identifying a step; step_num holds an integer
	 *  form_col — the events table has a form_type column to split by
	 *  landing  — page id lives in step_key on 'landing' rows (dental, before page_id existed)
	 */
	private static function analytics_sources() {
		return [
			'dental'       => [ 'label' => 'Contact Form + GHL', 'events' => 'cfg_events',  'entries' => 'cfg_entries',  'event' => 'event_type', 'done' => [ 'complete' ], 'step' => 'step_key', 'form_col' => true,  'landing' => true,  'json' => 'meta', 'eform' => 'form_type' ],
			'autoshippers' => [ 'label' => 'Autoshippers Forms', 'events' => 'as_events',   'entries' => 'as_entries',   'event' => 'event_type', 'done' => [ 'complete' ], 'step' => 'step_key', 'form_col' => false, 'landing' => false, 'json' => 'data', 'eform' => 'tag' ],
			'cftgroup'     => [ 'label' => 'CFT Group Forms',    'events' => 'cftg_funnel', 'entries' => 'cftg_entries', 'event' => 'event',      'done' => [ 'submit' ],   'step' => 'step_num', 'form_col' => true,  'landing' => false, 'json' => 'data', 'eform' => 'form_type' ],
		];
	}

	/**
	 * Sites with our own custom form code instead of a form plugin (CFT Storage, PackOnce).
	 * Leads are private posts with prefixed meta; the funnel is a table of daily counters
	 * (day, page, step, device, channel, n) — no sessions, so counts are visitor steps.
	 *  steps    — funnel steps after the form is seen, in order; 'submit' is a sent lead
	 *  page_map — how the counter's page key becomes a path ('path' = already a path)
	 */
	private static function custom_sources() {
		return [
			'cftstorage' => [ 'label' => 'CFT Storage quote form', 'post_type' => 'cft_lead', 'meta' => '_cft_', 'counters' => 'cft_form_events', 'page_map' => 'path',
				'form_key' => 'type', 'form_default' => 'Quote', 'steps' => [ 'view' => 'Saw a form', 'start' => 'Started a form', 'submit' => 'Sent a request' ] ],
			'packonce'   => [ 'label' => 'PackOnce estimator', 'post_type' => 'po_lead', 'meta' => '_po_', 'counters' => 'po_form_events', 'page_map' => 'key',
				'form_key' => '', 'form_default' => 'Moving estimate', 'steps' => [ 'view' => 'Saw the form', 'start' => 'Started the form', 'route' => 'Entered a route', 'size' => 'Chose a home size', 'submit' => 'Sent details' ] ],
		];
	}

	/** Counter page key → canonical path. CFT stores "/form-a/", PackOnce stores "home", "moving"… */
	private static function custom_page_path( $key, array $cfg ) {
		$key = (string) $key;
		if ( 'path' === $cfg['page_map'] ) { return '' === $key ? '' : $key; }
		if ( '' === $key ) { return ''; }
		return 'home' === $key ? '/' : '/' . trim( $key, '/' ) . '/';
	}

	/** Leads of one custom source in [since, until): id, date, name, email, phone, form, ghl, page, utm. */
	private static function custom_leads( array $cfg, $since, $until, $limit = 5000 ) {
		if ( ! post_type_exists( $cfg['post_type'] ) && ! self::custom_has_posts( $cfg ) ) { return null; }
		$ids = get_posts( [ 'post_type' => $cfg['post_type'], 'post_status' => [ 'private', 'publish' ], 'numberposts' => $limit, 'fields' => 'ids',
			'orderby' => 'date', 'order' => 'DESC', 'suppress_filters' => true,
			'date_query' => [ [ 'after' => $since, 'before' => $until, 'inclusive' => true, 'column' => 'post_date' ] ] ] );
		if ( $ids ) { update_meta_cache( 'post', $ids ); }
		$m   = $cfg['meta'];
		$out = [];
		foreach ( $ids as $id ) {
			$g   = static function ( $k ) use ( $id, $m ) { return get_post_meta( $id, $m . $k, true ); };
			$utm = $g( 'utm' );
			$form = $cfg['form_key'] ? (string) $g( $cfg['form_key'] ) : '';
			$out[] = [
				'id' => (int) $id, 'date' => get_post_field( 'post_date', $id ), 'name' => (string) $g( 'name' ), 'email' => (string) $g( 'email' ),
				'phone' => (string) $g( 'phone' ), 'form' => '' !== $form ? $form : $cfg['form_default'], 'ghl' => strtolower( (string) $g( 'ghl' ) ),
				'page' => (string) $g( 'page' ), 'j' => is_array( $utm ) ? $utm : [],
			];
		}
		return $out;
	}
	private static function custom_has_posts( array $cfg ) {
		global $wpdb;
		return (bool) $wpdb->get_var( $wpdb->prepare( "SELECT 1 FROM {$wpdb->posts} WHERE post_type = %s LIMIT 1", $cfg['post_type'] ) ); // phpcs:ignore WordPress.DB
	}

	/** One funnel "source" block for a custom setup, in the same shape as the plugin sources. */
	private static function custom_funnel( array $cfg, $since, $until ) {
		global $wpdb;
		$table  = $wpdb->prefix . $cfg['counters'];
		$has_ev = self::table_exists( $table );
		$leads  = self::custom_leads( $cfg, $since, $until );
		if ( ! $has_ev && null === $leads ) { return null; }
		$src = [ 'label' => $cfg['label'], 'has_events' => $has_ev, 'tracks_calls' => false, 'pages' => [], 'steps' => [], 'totals' => [] ];

		if ( $has_ev ) {
			$d1   = substr( $since, 0, 10 );
			$d2   = '9999' === substr( $until, 0, 4 ) ? '9999-12-31' : gmdate( 'Y-m-d', strtotime( $until ) - 1 );
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT page, step, SUM(n) AS n FROM `{$table}` WHERE day >= %s AND day <= %s GROUP BY page, step", $d1, $d2 ), ARRAY_A ); // phpcs:ignore WordPress.DB
			$pages = []; $stepTot = [];
			foreach ( (array) $rows as $r ) {
				$path = self::custom_page_path( $r['page'], $cfg );
				$c    = '' === $path ? [ 'path' => '', 'page_id' => 0 ] : self::canonical_page( home_url( $path ) );
				$k    = $c['path'];
				if ( ! isset( $pages[ $k ] ) ) { $pages[ $k ] = [ 'canon' => $c, 'visit' => 0, 'view' => 0, 'start' => 0, 'submit' => 0, 'call' => 0 ]; }
				if ( isset( $pages[ $k ][ $r['step'] ] ) ) { $pages[ $k ][ $r['step'] ] += (int) $r['n']; }
				$stepTot[ $r['step'] ] = ( $stepTot[ $r['step'] ] ?? 0 ) + (int) $r['n'];
			}
			uasort( $pages, static function ( $a, $b ) { return $b['view'] <=> $a['view']; } );
			$t = [ 'views' => 0, 'form_fills' => 0, 'calls' => 0, 'call_sessions' => 0, 'calls_only_taps' => 0, 'calls_only_sessions' => 0 ];
			foreach ( $pages as $p ) {
				// A form view is the denominator; pages with only visits/calls have no form on them.
				$views = $p['view']; $fills = $p['submit']; $calls = $p['call'];
				if ( ! $views && ! $fills && ! $calls ) { continue; }
				$c     = $p['canon'];
				$label = '' === $c['path'] ? self::describe_page( '' ) : ( $c['page_id'] ? self::describe_page( (string) $c['page_id'] ) : self::describe_page( home_url( $c['path'] ) ) );
				$src['pages'][] = array_merge( $label, [
					'path' => $c['path'], 'form_type' => null, 'views' => $views, 'starts' => $p['start'], 'form_fills' => $fills,
					'calls' => $calls, 'call_sessions' => $calls,
					'conv_total_pct' => $views > 0 ? round( ( $fills + $calls ) / $views * 100, 1 ) : null,
					'conv_form_pct'  => $views > 0 ? round( $fills / $views * 100, 1 ) : null,
					'conv_call_pct'  => $views > 0 ? round( $calls / $views * 100, 1 ) : null,
				] );
				$t['calls'] += $calls;
				if ( $views > 0 ) { $t['views'] += $views; $t['form_fills'] += $fills; $t['call_sessions'] += $calls; }
				else { $t['calls_only_taps'] += $calls; $t['calls_only_sessions'] += $calls; }
				if ( $calls > 0 ) { $src['tracks_calls'] = true; }
			}
			$t['conv_total_pct'] = $t['views'] > 0 ? round( ( $t['form_fills'] + $t['call_sessions'] ) / $t['views'] * 100, 1 ) : null;
			$t['conv_form_pct']  = $t['views'] > 0 ? round( $t['form_fills'] / $t['views'] * 100, 1 ) : null;
			$t['conv_call_pct']  = $t['views'] > 0 ? round( $t['call_sessions'] / $t['views'] * 100, 1 ) : null;
			$src['totals'] = $t;
			// Where people stop: each step's count minus the next step's.
			$keys = array_keys( $cfg['steps'] );
			foreach ( $keys as $i => $k ) {
				if ( 'submit' === $k ) { continue; }
				$reached = (int) ( $stepTot[ $k ] ?? 0 );
				$next    = isset( $keys[ $i + 1 ] ) ? (int) ( $stepTot[ $keys[ $i + 1 ] ] ?? 0 ) : 0;
				if ( $reached ) { $src['steps'][] = [ 'form_type' => null, 'step' => $cfg['steps'][ $k ], 'reached' => $reached, 'drop_offs' => max( 0, $reached - $next ) ]; }
			}
		}

		if ( null !== $leads ) {
			$byday = []; $bad = 0; $status = [];
			foreach ( $leads as $l ) {
				$day = substr( $l['date'], 0, 10 );
				$byday[ $day ] = ( $byday[ $day ] ?? 0 ) + 1;
				if ( 'failed' === $l['ghl'] ) { $bad++; }
				$st = $l['ghl'] ?: 'unknown'; $status[ $st ] = ( $status[ $st ] ?? 0 ) + 1;
			}
			ksort( $byday );
			$total = count( $leads );
			$src['leads']   = self::breakdown_rows( array_map( static function ( $l ) { return [ 'created_at' => $l['date'], 'form' => $l['form'], 'j' => $l['j'] ]; }, $leads ) );
			$src['entries'] = [
				'total' => $total, 'failed' => $bad, 'success_pct' => $total ? round( ( $total - $bad ) / $total * 100, 1 ) : null,
				'by_status' => array_map( static function ( $k, $v ) { return [ 'status' => $k, 'cnt' => $v ]; }, array_keys( $status ), $status ),
				'by_day' => array_map( static function ( $k, $v ) { return [ 'day' => $k, 'cnt' => $v ]; }, array_keys( $byday ), $byday ),
			];
		}
		return $src;
	}

	private static function table_exists( $table ) {
		global $wpdb;
		return $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) === $table; // phpcs:ignore WordPress.DB
	}

	private static function column_exists( $table, $column ) {
		global $wpdb;
		return (bool) $wpdb->get_var( $wpdb->prepare( "SHOW COLUMNS FROM `{$table}` LIKE %s", $column ) ); // phpcs:ignore WordPress.DB
	}

	/**
	 * SQL expression giving a page identity for a row, whatever the plugin's schema.
	 * Falls back to the dental plugin's habit of putting the page id in step_key on
	 * 'landing' events, so per-page numbers work before call tracking ships.
	 */
	private static function page_expr( $table, array $cfg, $alias = '' ) {
		$a     = $alias ? $alias . '.' : '';
		$parts = [];
		if ( self::column_exists( $table, 'page_id' ) )  { $parts[] = "CASE WHEN {$a}page_id > 0 THEN CAST({$a}page_id AS CHAR) END"; }
		if ( self::column_exists( $table, 'page_url' ) ) { $parts[] = "NULLIF({$a}page_url, '')"; }
		// Dental plugin before page_id existed: the page id lives in step_key on 'landing'.
		if ( $cfg['landing'] ) { $parts[] = "CASE WHEN {$a}{$cfg['event']} = 'landing' AND CAST({$a}step_key AS UNSIGNED) > 0 THEN {$a}step_key END"; }
		if ( ! $parts ) { return "''"; }
		return 'COALESCE(' . implode( ', ', $parts ) . ", '')";
	}

	/**
	 * One identity per page. Older events stored only a URL, newer ones a post id, so the
	 * same page can arrive under both — normalise both to the page's path.
	 */
	private static function canonical_page( $key ) {
		$key = (string) $key;
		if ( '' === $key ) { return [ 'path' => '', 'page_id' => 0 ]; }
		if ( ctype_digit( $key ) ) {
			$id   = (int) $key;
			$link = get_permalink( $id );
			$path = $link ? wp_parse_url( $link, PHP_URL_PATH ) : "#{$id}";
		} else {
			$path = wp_parse_url( $key, PHP_URL_PATH );
			$id   = 0;
		}
		$path = '/' . trim( strtolower( (string) ( $path ?: '/' ) ), '/' );
		if ( ! $id && '#' !== substr( $path, 0, 1 ) ) {
			$id = '/' === $path ? (int) get_option( 'page_on_front' ) : (int) url_to_postid( home_url( $path ) );
		}
		return [ 'path' => $path, 'page_id' => $id ];
	}

	/** Turn a page key (post id or url) into something readable, without extra queries per row. */
	private static function describe_page( $key ) {
		if ( '' === $key ) { return [ 'page' => '', 'title' => '(not attributed)', 'url' => '' ]; }
		if ( ctype_digit( (string) $key ) ) {
			$id = (int) $key;
			return [ 'page' => $key, 'page_id' => $id, 'title' => get_the_title( $id ) ?: "#{$id}", 'url' => get_permalink( $id ) ?: '' ];
		}
		$path = wp_parse_url( $key, PHP_URL_PATH );
		$path = ( ! $path || '/' === $path ) ? 'Home' : $path;
		return [ 'page' => $key, 'title' => $path, 'url' => $key ];
	}

	/** GET /analytics/funnel?days=30 — per-page views, form fills, calls and conversion. */
	public static function analytics_funnel( WP_REST_Request $r ) {
		global $wpdb;

		$days  = min( 365, max( 1, (int) ( $r->get_param( 'days' ) ?: 30 ) ) );
		// offset shifts the window back, so the dashboard can ask for the previous period.
		$offset = min( 730, max( 0, (int) $r->get_param( 'offset' ) ) );
		$now    = current_time( 'timestamp' );
		$since  = gmdate( 'Y-m-d H:i:s', strtotime( '-' . ( $days + $offset ) . ' days', $now ) );
		$until  = $offset ? gmdate( 'Y-m-d H:i:s', strtotime( "-{$offset} days", $now ) ) : '9999-12-31 00:00:00';
		$out    = [ 'ok' => true, 'site' => home_url(), 'days' => $days, 'offset' => $offset, 'since' => $since, 'until' => $offset ? $until : null, 'sources' => [] ];

		foreach ( self::analytics_sources() as $key => $cfg ) {
			$events  = $wpdb->prefix . $cfg['events'];
			$entries = $wpdb->prefix . $cfg['entries'];
			$has_ev  = self::table_exists( $events );
			$has_en  = self::table_exists( $entries );
			if ( ! $has_ev && ! $has_en ) { continue; }

			$src = [
				'label'           => $cfg['label'],
				'has_events'      => $has_ev,
				'tracks_calls'    => false,
				'pages'           => [],
				'steps'           => [],
				'totals'          => [],
			];

			if ( $has_ev ) {
				$has_form = $cfg['form_col'] && self::column_exists( $events, 'form_type' );
				$formsel  = $has_form ? 'form_type' : "''";
				$page     = self::page_expr( $events, $cfg );
				$page_pe  = self::page_expr( $events, $cfg, 'pe' );
				$form_pe  = $has_form ? 'pe.form_type' : "''";
				$evc      = $cfg['event'];   // event_type | event — fixed names from config, never input
				$stc      = $cfg['step'];    // step_key | step_num
				$done     = "'" . implode( "','", array_map( 'esc_sql', $cfg['done'] ) ) . "'";
				$has_step = self::column_exists( $events, $stc );
				$step_set = 'step_num' === $stc ? "{$stc} > 0" : "{$stc} <> ''";

				// Attribute each session to the first event that carries a page. Sessions with
				// no page at all (older events) are kept under an empty page, not dropped.
				// Plain joins only — this has to run the same on every client's MySQL.
				$form_fe = $has_form ? "COALESCE(NULLIF(pe.form_type, ''), fe.form_type, '')" : "''";
				$sql = "
					SELECT s.page, s.form_type,
						COUNT(DISTINCT CASE WHEN ev.{$evc} IN ('view','landing') THEN ev.session_id END) AS views,
						COUNT(DISTINCT CASE WHEN ev.{$evc} = 'start'        THEN ev.session_id END) AS starts,
						COUNT(DISTINCT CASE WHEN ev.{$evc} IN ({$done})     THEN ev.session_id END) AS form_fills,
						COUNT(CASE WHEN ev.{$evc} = 'call' THEN 1 END)                              AS calls,
						COUNT(DISTINCT CASE WHEN ev.{$evc} = 'call' THEN ev.session_id END)         AS call_sessions
					FROM (
						SELECT f.session_id, {$page_pe} AS page, {$form_fe} AS form_type
						FROM (
							SELECT session_id,
								MIN(CASE WHEN {$page} <> '' THEN id END) AS first_page_id,
								MIN(id) AS first_id
							FROM `{$events}`
							WHERE created_at >= %s AND created_at < %s AND session_id <> ''
							GROUP BY session_id
						) f
						LEFT JOIN `{$events}` pe ON pe.id = f.first_page_id
						LEFT JOIN `{$events}` fe ON fe.id = f.first_id
					) s
					JOIN `{$events}` ev ON ev.session_id = s.session_id AND ev.created_at >= %s AND ev.created_at < %s
					GROUP BY s.page, s.form_type
					ORDER BY views DESC";
				$rows = $wpdb->get_results( $wpdb->prepare( $sql, $since, $until, $since, $until ), ARRAY_A ); // phpcs:ignore WordPress.DB

				// Taps on pages with no form views (contact page, header phone number) are real
				// calls but have no denominator, so they're counted apart from the rate.
				// Each session sits in exactly one row, so rows for the same page can be summed.
				$merged = [];
				foreach ( (array) $rows as $row ) {
					$c    = self::canonical_page( $row['page'] );
					$mkey = $c['path'] . '|' . $row['form_type'];   // not $key: that's the plugin name
					if ( ! isset( $merged[ $mkey ] ) ) {
						$merged[ $mkey ] = [ 'canon' => $c, 'form_type' => $row['form_type'], 'views' => 0, 'starts' => 0, 'form_fills' => 0, 'calls' => 0, 'call_sessions' => 0 ];
					}
					foreach ( [ 'views', 'starts', 'form_fills', 'calls', 'call_sessions' ] as $k ) { $merged[ $mkey ][ $k ] += (int) $row[ $k ]; }
				}
				uasort( $merged, static function ( $a, $b ) { return $b['views'] <=> $a['views']; } );

				$t = [ 'views' => 0, 'form_fills' => 0, 'calls' => 0, 'call_sessions' => 0, 'calls_only_taps' => 0, 'calls_only_sessions' => 0 ];
				foreach ( $merged as $row ) {
					$views  = (int) $row['views'];
					$fills  = (int) $row['form_fills'];
					$calls  = (int) $row['calls'];
					$csess  = (int) $row['call_sessions'];
					$conv   = $views > 0 ? round( ( $fills + $csess ) / $views * 100, 1 ) : null;
					$c      = $row['canon'];
					$label  = '' === $c['path'] ? self::describe_page( '' )
						: ( $c['page_id'] ? self::describe_page( (string) $c['page_id'] ) : self::describe_page( home_url( $c['path'] ) ) );
					$src['pages'][] = array_merge( $label, [
						'path'           => $c['path'],
						'form_type'      => $row['form_type'] ?: null,
						'views'          => $views,
						'starts'         => (int) $row['starts'],
						'form_fills'     => $fills,
						'calls'          => $calls,
						'call_sessions'  => $csess,
						'conv_total_pct' => $conv,
						'conv_form_pct'  => $views > 0 ? round( $fills / $views * 100, 1 ) : null,
						'conv_call_pct'  => $views > 0 ? round( $csess / $views * 100, 1 ) : null,
					] );
					$t['calls'] += $calls;
					if ( $views > 0 ) {
						$t['views'] += $views; $t['form_fills'] += $fills; $t['call_sessions'] += $csess;
					} else {
						$t['calls_only_taps'] += $calls; $t['calls_only_sessions'] += $csess;
					}
					if ( $calls > 0 ) { $src['tracks_calls'] = true; }
				}
				$t['conv_total_pct'] = $t['views'] > 0 ? round( ( $t['form_fills'] + $t['call_sessions'] ) / $t['views'] * 100, 1 ) : null;
				$t['conv_form_pct']  = $t['views'] > 0 ? round( $t['form_fills'] / $t['views'] * 100, 1 ) : null;
				$t['conv_call_pct']  = $t['views'] > 0 ? round( $t['call_sessions'] / $t['views'] * 100, 1 ) : null;
				$src['totals'] = $t;

				// Where people stop: the last step of sessions that never submitted.
				$steps = $drops = [];
				if ( $has_step ) {
					$steps = $wpdb->get_results( $wpdb->prepare( "
						SELECT {$formsel} AS form_type, {$stc} AS step,
							COUNT(DISTINCT session_id) AS reached
						FROM `{$events}`
						WHERE {$evc} = 'step' AND created_at >= %s AND created_at < %s AND {$step_set}
						GROUP BY form_type, step ORDER BY reached DESC LIMIT 60", $since, $until ), ARRAY_A ); // phpcs:ignore WordPress.DB
					$last_form = $has_form ? 'le.form_type' : "''";
					$drops = $wpdb->get_results( $wpdb->prepare( "
						SELECT {$last_form} AS form_type, le.{$stc} AS step, COUNT(*) AS drop_offs
						FROM (
							SELECT session_id, MAX(id) AS last_id
							FROM `{$events}`
							WHERE {$evc} = 'step' AND created_at >= %s AND created_at < %s
								AND session_id NOT IN (SELECT session_id FROM `{$events}` WHERE {$evc} IN ({$done}) AND created_at >= %s AND created_at < %s)
							GROUP BY session_id
						) ls
						JOIN `{$events}` le ON le.id = ls.last_id
						GROUP BY form_type, step ORDER BY drop_offs DESC LIMIT 60", $since, $until, $since, $until ), ARRAY_A ); // phpcs:ignore WordPress.DB
				}
				$dropmap = [];
				foreach ( (array) $drops as $d ) { $dropmap[ $d['form_type'] . '|' . $d['step'] ] = (int) $d['drop_offs']; }
				foreach ( (array) $steps as $st ) {
					$src['steps'][] = [
						'form_type' => $st['form_type'] ?: null,
						// CFT numbers its steps; the other plugins name them.
						'step'      => 'step_num' === $stc ? 'Step ' . (int) $st['step'] : $st['step'],
						'reached'   => (int) $st['reached'],
						'drop_offs' => $dropmap[ $st['form_type'] . '|' . $st['step'] ] ?? 0,
					];
				}
			}

			if ( $has_en ) {
				$statuses = $wpdb->get_results( $wpdb->prepare(
					"SELECT ghl_status AS status, COUNT(*) AS cnt FROM `{$entries}` WHERE created_at >= %s AND created_at < %s GROUP BY ghl_status", $since, $until ), ARRAY_A ); // phpcs:ignore WordPress.DB
				$byday = $wpdb->get_results( $wpdb->prepare(
					"SELECT DATE(created_at) AS day, COUNT(*) AS cnt FROM `{$entries}` WHERE created_at >= %s AND created_at < %s GROUP BY DATE(created_at) ORDER BY day ASC", $since, $until ), ARRAY_A ); // phpcs:ignore WordPress.DB
				$total = 0; $bad = 0;
				foreach ( (array) $statuses as $st ) {
					$total += (int) $st['cnt'];
					if ( in_array( strtolower( (string) $st['status'] ), [ 'error', 'failed' ], true ) ) { $bad += (int) $st['cnt']; }
				}
				$src['leads'] = self::lead_breakdown( $entries, $cfg, $since, $until );
				$src['entries'] = [
					'total'       => $total,
					'failed'      => $bad,
					'success_pct' => $total > 0 ? round( ( $total - $bad ) / $total * 100, 1 ) : null,
					'by_status'   => $statuses,
					'by_day'      => $byday,
				];
			}

			$out['sources'][ $key ] = $src;
		}

		foreach ( self::custom_sources() as $key => $cfg ) {
			$src = self::custom_funnel( $cfg, $since, $until );
			if ( $src ) { $out['sources'][ $key ] = $src; }
		}
		$qi = self::quality_index( $since, $until );
		foreach ( $out['sources'] as $key => &$src ) {
			if ( isset( $src['entries'] ) ) {
				$src['entries']['repeats'] = $qi['counts'][ $key ]['repeats'] ?? 0;
				$src['entries']['spam']    = $qi['counts'][ $key ]['spam'] ?? 0;
			}
		}
		unset( $src );
		if ( ! $out['sources'] ) { $out['note'] = 'No known form plugin tables found on this site.'; }
		return $out;
	}



	/* ─── lead quality: repeats and likely spam ─── */

	/** A short reason when a lead looks like junk, else ''. Deliberately conservative. */
	private static function spam_reason( $name, $email, $phone ) {
		$name  = trim( (string) $name ); $email = strtolower( trim( (string) $email ) ); $phone = (string) $phone;
		$n     = strtolower( $name );
		$dig   = preg_replace( '/\D/', '', $phone );
		$local = strstr( $email, '@', true ) ?: '';
		$dom   = substr( strrchr( $email, '@' ) ?: '', 1 );
		if ( preg_match( '~https?://|www\.|\.(ru|cn|xyz|top)\b|<a\s~i', $name ) ) { return 'Link in the name'; }
		if ( preg_match( '/^(test|testing|asdf|qwerty|aaa+|xxx+|abc|fake|none|na|n\/a|demo|sample)(\s|$)/i', $n ) || in_array( $local, [ 'test', 'testing', 'asdf', 'qwerty', 'fake', 'abc' ], true ) ) { return 'Test or placeholder entry'; }
		if ( '' !== $name && ! preg_match( '/\p{L}/u', $name ) ) { return 'Name has no letters'; }
		if ( preg_match( '/(.)\1{4,}/u', $n ) ) { return 'Repeated characters in the name'; }
		foreach ( preg_split( '/\s+/', $n ) as $w ) { if ( preg_match( '/[bcdfghjklmnpqrstvwxz]{6,}/i', $w ) ) { return 'Gibberish name'; } }
		$disposable = [ 'mailinator.com', 'guerrillamail.com', 'yopmail.com', '10minutemail.com', 'tempmail.com', 'temp-mail.org', 'sharklasers.com', 'trashmail.com', 'getnada.com', 'dispostable.com', 'maildrop.cc', 'throwawaymail.com' ];
		if ( in_array( $dom, $disposable, true ) ) { return 'Throwaway email address'; }
		if ( '' !== $dig ) {
			if ( strlen( $dig ) < 7 ) { return 'Phone number too short'; }
			if ( preg_match( '/^(\d)\1+$/', $dig ) ) { return 'Fake phone number'; }
			if ( false !== strpos( '0123456789012345678901', $dig ) || false !== strpos( '9876543210987654321098', $dig ) ) { return 'Fake phone number'; }
		}
		if ( '' === $email && '' === $dig ) { return 'No email or phone'; }
		return '';
	}

	/**
	 * Every lead on the site in [since, until), across all forms: how many times the same
	 * person (same email or phone) sent something, whether this row is a repeat of an earlier
	 * one, and a spam reason. Keyed "source-id" like /entries rows. Cached per request.
	 */
	private static function quality_index( $since, $until ) {
		static $cache = [];
		$ck = $since . '|' . $until;
		if ( isset( $cache[ $ck ] ) ) { return $cache[ $ck ]; }
		global $wpdb;
		$all = [];
		foreach ( self::analytics_sources() as $key => $cfg ) {
			$t = $wpdb->prefix . $cfg['entries'];
			if ( ! self::table_exists( $t ) ) { continue; }
			$res = $wpdb->get_results( $wpdb->prepare( "SELECT id, created_at, first_name, last_name, email, phone FROM `{$t}` WHERE created_at >= %s AND created_at < %s LIMIT 20000", $since, $until ), ARRAY_A ); // phpcs:ignore WordPress.DB
			foreach ( (array) $res as $r ) { $all[] = [ 'k' => $key . '-' . $r['id'], 'src' => $key, 'date' => $r['created_at'], 'name' => trim( $r['first_name'] . ' ' . $r['last_name'] ), 'email' => $r['email'], 'phone' => $r['phone'] ]; }
		}
		foreach ( self::custom_sources() as $key => $cfg ) {
			foreach ( (array) self::custom_leads( $cfg, $since, $until, 20000 ) as $l ) { $all[] = [ 'k' => $key . '-' . $l['id'], 'src' => $key, 'date' => $l['date'], 'name' => $l['name'], 'email' => $l['email'], 'phone' => $l['phone'] ]; }
		}
		usort( $all, static function ( $a, $b ) { return strcmp( $a['date'], $b['date'] ) ?: strcmp( $a['k'], $b['k'] ); } );
		$keys = static function ( $r ) {
			$out = [];
			$e   = strtolower( trim( (string) $r['email'] ) );
			if ( false !== strpos( $e, '@' ) && strlen( $e ) > 5 ) { $out[] = 'e:' . $e; }
			$d = preg_replace( '/\D/', '', (string) $r['phone'] );
			if ( strlen( $d ) >= 7 ) { $out[] = 'p:' . substr( $d, -10 ); }
			return $out;
		};
		$size = [];
		foreach ( $all as $r ) { foreach ( $keys( $r ) as $k ) { $size[ $k ] = ( $size[ $k ] ?? 0 ) + 1; } }
		$seen = []; $map = []; $counts = [];
		foreach ( $all as $r ) {
			$ks     = $keys( $r );
			$dupes  = 1; $repeat = false;
			foreach ( $ks as $k ) { $dupes = max( $dupes, $size[ $k ] ); if ( isset( $seen[ $k ] ) ) { $repeat = true; } }
			foreach ( $ks as $k ) { $seen[ $k ] = true; }
			$spam = self::spam_reason( $r['name'], $r['email'], $r['phone'] );
			$map[ $r['k'] ] = [ 'dupes' => $dupes, 'repeat' => $repeat, 'spam' => $spam ];
			$c = &$counts[ $r['src'] ];
			$c = ( $c ?? [ 'repeats' => 0, 'spam' => 0 ] );
			if ( $repeat ) { $c['repeats']++; }
			if ( '' !== $spam ) { $c['spam']++; }
			unset( $c );
		}
		return $cache[ $ck ] = [ 'map' => $map, 'counts' => $counts ];
	}

	private static function quality_fields( array $qmap, $k ) {
		$x = $qmap[ $k ] ?? [ 'dupes' => 1, 'repeat' => false, 'spam' => '' ];
		return [ 'dupes' => (int) $x['dupes'], 'repeat' => (bool) $x['repeat'], 'spam' => (string) $x['spam'] ];
	}

	/** Where a lead came from, from the tracking data the form saved with it. */
	private static function lead_source( array $j ) {
		$src = strtolower( trim( (string) ( $j['utm_source'] ?? '' ) ) );
		$med = strtolower( trim( (string) ( $j['utm_medium'] ?? '' ) ) );
		$ai  = '/chatgpt|openai|perplexity|claude\.ai|anthropic|gemini|bard\.google|copilot|you\.com|phind|deepseek|meta\.ai|grok|mistral/';
		if ( ! empty( $j['gclid'] ) || ! empty( $j['gbraid'] ) || ! empty( $j['wbraid'] ) || ( in_array( $src, [ 'google', 'adwords', 'googleads' ], true ) && in_array( $med, [ 'cpc', 'ppc', 'paid', 'paidsearch', 'paid_search' ], true ) ) ) { return 'Google Ads'; }
		if ( ! empty( $j['msclkid'] ) || ( in_array( $src, [ 'bing', 'microsoft' ], true ) && in_array( $med, [ 'cpc', 'ppc', 'paid', 'paidsearch', 'paid_search' ], true ) ) ) { return 'Microsoft Ads'; }
		if ( '' !== $src && preg_match( $ai, $src ) ) { return 'AI assistant'; } // ChatGPT & co. tag their links utm_source=chatgpt.com
		if ( ! empty( $j['fbclid'] ) || in_array( $src, [ 'facebook', 'fb', 'instagram', 'ig', 'meta' ], true ) ) { return 'Facebook / Instagram'; }
		if ( '' !== $src || ! empty( $j['utm_campaign'] ) ) { return 'Other campaigns'; }
		// No campaign tags: use where the visitor came from, when the form saved it ("(direct)" = typed / bookmarked).
		$ref = null;
		foreach ( [ 'referrer', 'cfg_referrer', 'landing_referrer', 'first_referrer' ] as $k ) { if ( isset( $j[ $k ] ) && '' !== trim( (string) $j[ $k ] ) ) { $ref = strtolower( trim( (string) $j[ $k ] ) ); break; } }
		if ( null === $ref ) { return 'Direct / organic'; } // older entries: no referrer saved
		$host = (string) wp_parse_url( $ref, PHP_URL_HOST );
		$host = preg_replace( '/^(www\.|m\.|l\.|lm\.)/', '', $host ? $host : $ref );
		$own  = preg_replace( '/^www\./', '', (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		if ( '(direct)' === $ref || 'direct' === $ref || '' === $host || $host === $own ) { return 'Direct'; }
		if ( preg_match( $ai, $host ) ) { return 'AI assistant'; }
		if ( preg_match( '/(^|\.)(google|bing|duckduckgo|yahoo|ecosia|baidu|yandex|startpage|brave|qwant|aol|ask)\./', $host . '.' ) || 'search.brave.com' === $host ) { return 'Organic search'; }
		if ( preg_match( '/(^|\.)(facebook|instagram|t\.co|twitter|x\.com|linkedin|lnkd|tiktok|youtube|youtu\.be|pinterest|reddit|threads|snapchat|whatsapp|nextdoor)/', $host ) ) { return 'Social'; }
		return 'Referral';
	}

	private static function entry_json( $raw ) {
		$j = json_decode( (string) $raw, true );
		return is_array( $j ) ? $j : [];
	}

	/** Counts by source, campaign, form, weekday and hour — never names, emails or phones. */
	private static function lead_breakdown( $table, array $cfg, $since, $until ) {
		global $wpdb;
		$jc   = self::column_exists( $table, $cfg['json'] ) ? $cfg['json'] : null;
		$fc   = self::column_exists( $table, $cfg['eform'] ) ? $cfg['eform'] : null;
		$cols = 'created_at' . ( $fc ? ", `{$fc}` AS form" : '' ) . ( $jc ? ", `{$jc}` AS j" : '' );
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT {$cols} FROM `{$table}` WHERE created_at >= %s AND created_at < %s ORDER BY id DESC LIMIT 5000", $since, $until ), ARRAY_A ); // phpcs:ignore WordPress.DB
		$rows = (array) $rows;
		foreach ( $rows as $i => $row ) { $rows[ $i ]['j'] = $jc ? self::entry_json( $row['j'] ?? '' ) : []; }
		return self::breakdown_rows( $rows );
	}

	/** Rows of { created_at, form, j (tracking array) } → counts. */
	private static function breakdown_rows( array $rows ) {
		$out = [ 'by_source' => [], 'by_campaign' => [], 'by_form' => [], 'by_form_source' => [], 'by_weekday' => array_fill( 0, 7, 0 ), 'by_hour' => array_fill( 0, 24, 0 ) ];
		foreach ( (array) $rows as $row ) {
			$j   = is_array( $row['j'] ?? null ) ? $row['j'] : [];
			$src = self::lead_source( $j );
			$out['by_source'][ $src ] = ( $out['by_source'][ $src ] ?? 0 ) + 1;
			$camp = trim( (string) ( $j['utm_campaign'] ?? '' ) );
			if ( '' !== $camp ) { $camp = mb_substr( $camp, 0, 80 ); $out['by_campaign'][ $camp ] = ( $out['by_campaign'][ $camp ] ?? 0 ) + 1; }
			$form = trim( (string) ( $row['form'] ?? '' ) );
			if ( '' !== $form ) {
				$out['by_form'][ $form ] = ( $out['by_form'][ $form ] ?? 0 ) + 1;
				// Where each form's leads came from — lets the dashboard explain views it can't tie to a page.
				$out['by_form_source'][ $form ][ $src ] = ( $out['by_form_source'][ $form ][ $src ] ?? 0 ) + 1;
			}
			$ts = strtotime( $row['created_at'] );
			if ( $ts ) { $out['by_weekday'][ (int) gmdate( 'w', $ts ) ]++; $out['by_hour'][ (int) gmdate( 'G', $ts ) ]++; }
		}
		arsort( $out['by_source'] ); arsort( $out['by_form'] ); arsort( $out['by_campaign'] );
		$out['by_campaign'] = array_slice( $out['by_campaign'], 0, 10, true );
		$out['sampled']     = count( (array) $rows ) >= 5000;
		return $out;
	}

	/**
	 * GET /entries?days=&page=&per_page=&q=&status=&form=
	 * The actual leads, newest first, from whichever form plugin the site runs. Contact
	 * details are included (that's the point), but never IP addresses or raw GHL payloads.
	 */
	public static function list_entries( WP_REST_Request $r ) {
		global $wpdb;
		$days     = min( 730, max( 1, (int) ( $r->get_param( 'days' ) ?: 30 ) ) );
		$per      = min( 200, max( 1, (int) ( $r->get_param( 'per_page' ) ?: 50 ) ) );
		$page     = max( 1, (int) $r->get_param( 'page' ) );
		$since    = gmdate( 'Y-m-d H:i:s', strtotime( "-{$days} days", current_time( 'timestamp' ) ) );
		$q        = trim( (string) $r->get_param( 'q' ) );
		$status   = sanitize_key( (string) $r->get_param( 'status' ) );
		$formf    = sanitize_text_field( (string) $r->get_param( 'form' ) );
		$sent     = [ 'ok', 'sent', 'success' ];
		$failed   = [ 'error', 'failed' ];
		$rows     = [];
		$total    = 0;
		$forms    = [];
		$qi       = self::quality_index( $since, '9999-12-31 00:00:00' );
		$qmap     = $qi['map'];
		$qwant    = in_array( $status, [ 'dup', 'spam' ], true ) ? $status : '';
		$qmatch   = static function ( $k ) use ( $qmap, $qwant ) {
			$x = $qmap[ $k ] ?? null;
			return 'dup' === $qwant ? ( $x && $x['dupes'] > 1 ) : ( $x && '' !== $x['spam'] );
		};

		foreach ( self::analytics_sources() as $key => $cfg ) {
			$t = $wpdb->prefix . $cfg['entries'];
			if ( ! self::table_exists( $t ) ) { continue; }
			$qids = null;
			if ( $qwant ) {
				$qids = [];
				foreach ( $qmap as $k => $x ) { if ( 0 === strpos( $k, $key . '-' ) && $qmatch( $k ) ) { $qids[] = (int) substr( $k, strlen( $key ) + 1 ); } }
				if ( ! $qids ) { continue; }
			}
			$jc = self::column_exists( $t, $cfg['json'] ) ? $cfg['json'] : null;
			$fc = self::column_exists( $t, $cfg['eform'] ) ? $cfg['eform'] : null;
			$mc = self::column_exists( $t, 'ghl_message' );

			$where = [ 'created_at >= %s' ]; $args = [ $since ];
			if ( '' !== $q ) {
				$like    = '%' . $wpdb->esc_like( $q ) . '%';
				$where[] = '(first_name LIKE %s OR last_name LIKE %s OR email LIKE %s OR phone LIKE %s)';
				array_push( $args, $like, $like, $like, $like );
			}
			if ( 'sent' === $status )   { $where[] = "ghl_status IN ('" . implode( "','", $sent ) . "')"; }
			if ( 'failed' === $status ) { $where[] = "ghl_status IN ('" . implode( "','", $failed ) . "')"; }
			if ( '' !== $formf && $fc ) { $where[] = "`{$fc}` = %s"; $args[] = $formf; }
			if ( $qids ) { $where[] = 'id IN (' . implode( ',', array_map( 'intval', $qids ) ) . ')'; }
			$clause = implode( ' AND ', $where );

			$total += (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM `{$t}` WHERE {$clause}", $args ) ); // phpcs:ignore WordPress.DB
			if ( $fc ) {
				foreach ( (array) $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT `{$fc}` FROM `{$t}` WHERE created_at >= %s", $since ) ) as $f ) { if ( '' !== $f ) { $forms[] = $f; } } // phpcs:ignore WordPress.DB
			}

			$cols = 'id, created_at, first_name, last_name, email, phone, ghl_status' . ( $fc ? ", `{$fc}` AS form" : '' ) . ( $jc ? ", `{$jc}` AS j" : '' ) . ( $mc ? ', ghl_message' : '' );
			$res  = $wpdb->get_results( $wpdb->prepare( "SELECT {$cols} FROM `{$t}` WHERE {$clause} ORDER BY created_at DESC, id DESC LIMIT %d", array_merge( $args, [ $per * $page ] ) ), ARRAY_A ); // phpcs:ignore WordPress.DB
			foreach ( (array) $res as $row ) {
				$j  = $jc ? self::entry_json( $row['j'] ) : [];
				$st = strtolower( (string) $row['ghl_status'] );
				$isf = in_array( $st, $failed, true );
				$rows[] = [
					'id'       => $key . '-' . $row['id'],
					'date'     => $row['created_at'],
					'form'     => $row['form'] ?? '',
					'name'     => trim( $row['first_name'] . ' ' . $row['last_name'] ),
					'email'    => $row['email'],
					'phone'    => $row['phone'],
					'status'   => in_array( $st, $sent, true ) ? 'sent' : ( in_array( $st, $failed, true ) ? 'failed' : ( $st ?: 'unknown' ) ),
					'source'   => self::lead_source( $j ),
					'campaign' => mb_substr( (string) ( $j['utm_campaign'] ?? '' ), 0, 80 ),
					'page'     => esc_url_raw( (string) ( $j['page_url'] ?? $j['landing'] ?? '' ) ),
					'reason'   => $isf ? self::fail_reason( $j, (string) ( $row['ghl_message'] ?? '' ) ) : '',
				] + self::quality_fields( $qmap, $key . '-' . $row['id'] );
			}
		}
		$until_all = '9999-12-31 00:00:00';
		foreach ( self::custom_sources() as $key => $cfg ) {
			$leads = self::custom_leads( $cfg, $since, $until_all );
			if ( null === $leads ) { continue; }
			foreach ( $leads as $l ) { $forms[] = $l['form']; }
			foreach ( $leads as $l ) {
				$isf = 'failed' === $l['ghl'];
				if ( 'failed' === $status && ! $isf ) { continue; }
				if ( 'sent' === $status && $isf ) { continue; }
				if ( '' !== $formf && $l['form'] !== $formf ) { continue; }
				if ( '' !== $q && false === stripos( $l['name'] . ' ' . $l['email'] . ' ' . $l['phone'], $q ) ) { continue; }
				if ( $qwant && ! $qmatch( $key . '-' . $l['id'] ) ) { continue; }
				$total++;
				$rows[] = [
					'id' => $key . '-' . $l['id'], 'date' => $l['date'], 'form' => $l['form'], 'name' => $l['name'], 'email' => $l['email'], 'phone' => $l['phone'],
					'status' => $isf ? 'failed' : ( $l['ghl'] ? 'sent' : 'unknown' ), 'source' => self::lead_source( $l['j'] ),
					'campaign' => mb_substr( (string) ( $l['j']['utm_campaign'] ?? '' ), 0, 80 ), 'page' => esc_url_raw( $l['page'] ),
					'reason' => $isf ? 'Not accepted by GoHighLevel — this site doesn\'t save the reason; add the lead by hand' : '',
				] + self::quality_fields( $qmap, $key . '-' . $l['id'] );
			}
		}
		usort( $rows, static function ( $a, $b ) { return strcmp( $b['date'], $a['date'] ) ?: strcmp( $b['id'], $a['id'] ); } );
		return [ 'ok' => true, 'total' => $total, 'page' => $page, 'per_page' => $per, 'forms' => array_values( array_unique( $forms ) ),
			'rows' => array_slice( $rows, ( $page - 1 ) * $per, $per ) ];
	}

	/**
	 * Short, human-readable reason a lead didn't reach GoHighLevel. Built from the HTTP code
	 * and the message GHL sent back — never the raw payload.
	 */
	private static function fail_reason( array $j, string $msg ) {
		$has  = isset( $j['_ghl_http_code'] ) || isset( $j['_ghl_http'] );
		$code = (int) ( $j['_ghl_http_code'] ?? $j['_ghl_http'] ?? 0 );
		$resp = $j['_ghl_response'] ?? '';
		$r    = is_array( $resp ) ? $resp : json_decode( (string) $resp, true );
		$text = '';
		if ( is_array( $r ) ) {
			$m    = $r['message'] ?? $r['msg'] ?? $r['error'] ?? '';
			$text = trim( is_array( $m ) ? implode( '; ', array_map( 'strval', array_filter( $m, 'is_scalar' ) ) ) : (string) $m );
		}
		// The plugin's own note, unless it's just "…: Array" from a stringified response.
		if ( '' === $text && '' !== trim( $msg ) && ! preg_match( '/\bArray\s*$/', $msg ) ) {
			$text = trim( $msg );
		}
		if ( '' === $text && ! is_array( $r ) && is_string( $resp ) && '' !== trim( $resp ) && strlen( $resp ) < 200 && false === strpos( $resp, '<' ) ) {
			$text = trim( $resp );
		}
		$hint = [ 0 => 'No response from GoHighLevel (timeout or connection error)', 400 => 'GoHighLevel rejected the data', 401 => 'GoHighLevel key is invalid or expired',
			403 => 'GoHighLevel key lacks permission', 404 => 'GoHighLevel location or field not found', 422 => 'GoHighLevel rejected a field value', 429 => 'GoHighLevel rate limit hit' ];
		$base = ! $has ? 'Not accepted by GoHighLevel (no details were saved for this lead)' : $hint[ $code ] ?? ( $code >= 500 ? 'GoHighLevel server error' : 'Not accepted by GoHighLevel' );
		if ( preg_match( '/email must be an email/i', $text ) ) {
			$text = "The email they typed isn't valid, so GoHighLevel refused the lead";
		} elseif ( preg_match( '/phone number/i', $text ) ) {
			$text = "The phone number they typed isn't valid, so GoHighLevel refused the lead";
		}
		$out  = ( $code ? "HTTP {$code} — " : '' ) . ( '' !== $text ? $text : $base );
		return mb_substr( wp_strip_all_tags( $out ), 0, 160 );
	}

	/* ─── CFT Group Forms (read-only) ─── */

	/**
	 * GET /cftg/entries — body/query: { since?, status?, form?, limit?, offset? }
	 * Read-only view of the CFT Group Forms entries table. Never writes, and never returns
	 * the ip column, the raw request, or the full raw response.
	 */
	public static function cftg_entries( WP_REST_Request $r ) {
		global $wpdb;

		$table = $wpdb->prefix . 'cftg_entries';
		$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ); // phpcs:ignore WordPress.DB
		if ( $found !== $table ) {
			return new WP_Error( 'cftg_missing', 'cftg_entries table not found', [ 'status' => 404, 'error' => 'cftg_entries table not found' ] );
		}

		$where  = [ '1=1' ];
		$params = [];

		$since = (string) $r->get_param( 'since' );
		if ( $since && preg_match( '/^\d{4}-\d{2}-\d{2}$/', $since ) ) {
			$where[]  = 'created_at >= %s';
			$params[] = $since . ' 00:00:00';
		}

		$status = (string) $r->get_param( 'status' );
		if ( in_array( $status, [ 'sent', 'failed', 'pending' ], true ) ) {
			$where[]  = 'ghl_status = %s';
			$params[] = $status;
		}

		$form = sanitize_key( (string) $r->get_param( 'form' ) );
		if ( $form ) {
			$where[]  = 'form_type = %s';
			$params[] = $form;
		}

		$limit  = min( 2000, max( 1, (int) ( $r->get_param( 'limit' ) ?: 500 ) ) );
		$offset = max( 0, (int) $r->get_param( 'offset' ) );
		$clause = implode( ' AND ', $where );

		// $table is built from $wpdb->prefix and $clause only ever holds %s placeholders;
		// every request value goes through prepare().
		$total = (int) ( $params
			? $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM `{$table}` WHERE {$clause}", $params ) ) // phpcs:ignore WordPress.DB
			: $wpdb->get_var( "SELECT COUNT(*) FROM `{$table}`" ) ); // phpcs:ignore WordPress.DB

		$sql  = "SELECT id, created_at, form_type, first_name, last_name, email, phone, postal, tag, ghl_status, ghl_message, data
			FROM `{$table}` WHERE {$clause} ORDER BY id DESC LIMIT %d OFFSET %d";
		$rows = $wpdb->get_results( $wpdb->prepare( $sql, array_merge( $params, [ $limit, $offset ] ) ), ARRAY_A ); // phpcs:ignore WordPress.DB

		$out = [];
		foreach ( (array) $rows as $row ) {
			$data = json_decode( (string) ( $row['data'] ?? '' ), true );
			$data = is_array( $data ) ? $data : [];
			unset( $row['data'] );

			$resp = json_decode( (string) ( $data['_ghl_response'] ?? '' ), true );
			$resp = is_array( $resp ) ? $resp : [];

			$row['ghl_http']       = $data['_ghl_http'] ?? null;
			$row['ghl_new']        = array_key_exists( 'new', $resp ) ? (bool) $resp['new'] : null;
			$row['ghl_contact_id'] = $resp['contact']['id'] ?? null;
			$row['ghl_error']      = $resp['message'] ?? null;
			$row['retag_http']     = $data['_ghl_retag_http'] ?? null;

			$out[] = $row;
		}

		return [ 'total' => $total, 'count' => count( $out ), 'rows' => $out ];
	}

	/* ─── plugin settings (allowlisted options, merge + backup + restore) ─── */

	/** Only these options may be read or written. cfg_aligner_steps is CFG_ALG_OPTION's real name. */
	const PLUGIN_OPTION_ALLOWLIST = [ 'cfg_settings', 'cfg_aligner_steps', 'cfg_review_settings' ];

	/** Defaults function per option, used to decide which keys are legitimate. */
	const PLUGIN_OPTION_DEFAULTS = [
		'cfg_settings'        => 'cfg_defaults',
		'cfg_aligner_steps'   => 'cfg_aligner_defaults',
		'cfg_review_settings' => 'cfg_review_defaults',
	];

	private static function check_option_name( $option ) {
		if ( ! in_array( $option, self::PLUGIN_OPTION_ALLOWLIST, true ) ) {
			return new WP_Error( 'forbidden', 'That option is not allowed. Allowed: ' . implode( ', ', self::PLUGIN_OPTION_ALLOWLIST ), [ 'status' => 403 ] );
		}
		return true;
	}

	/** Keys that already exist in the stored option, plus the plugin's own defaults. */
	private static function known_keys( $option, array $stored ) {
		$keys = array_keys( $stored );
		$fn   = self::PLUGIN_OPTION_DEFAULTS[ $option ] ?? '';
		if ( $fn && function_exists( $fn ) ) {
			$defaults = $fn();
			if ( is_array( $defaults ) ) { $keys = array_merge( $keys, array_keys( $defaults ) ); }
		}
		return array_values( array_unique( $keys ) );
	}

	private static function backup_key( $option ) {
		return 'claude_bridge_backup_' . $option;
	}

	/**
	 * Write a value back exactly as given, bypassing any sanitize_option callback.
	 * Restoring a backup must reproduce the old bytes — if a sanitize callback is what
	 * corrupted the value, running the restore through it again would corrupt it too.
	 */
	private static function write_option_raw( $option, $value ) {
		$force = static function () use ( $value ) { return $value; };
		add_filter( "sanitize_option_{$option}", $force, PHP_INT_MAX );
		self::silently( static function () use ( $option, $value ) { update_option( $option, $value ); } );
		remove_filter( "sanitize_option_{$option}", $force, PHP_INT_MAX );
	}

	/** Push the current value onto the backup stack, newest first, keeping 5. */
	private static function push_backup( $option, $value ) {
		$key   = self::backup_key( $option );
		$stack = get_option( $key, [] );
		if ( ! is_array( $stack ) ) { $stack = []; }
		array_unshift( $stack, [ 'at' => gmdate( 'c' ), 'value' => $value ] );
		update_option( $key, array_slice( $stack, 0, 5 ), false );
	}

	/** GET /plugin-settings?option=…&keys=a,b — whole option when keys is omitted. */
	public static function get_plugin_settings( WP_REST_Request $r ) {
		$option = (string) $r->get_param( 'option' );
		$check  = self::check_option_name( $option );
		if ( is_wp_error( $check ) ) { return $check; }

		$stored = get_option( $option, [] );
		if ( ! is_array( $stored ) ) { $stored = []; }

		$keys = array_values( array_filter( array_map( 'trim', explode( ',', (string) $r->get_param( 'keys' ) ) ) ) );
		if ( ! $keys ) {
			return [ 'ok' => true, 'option' => $option, 'values' => $stored ];
		}

		$out     = [];
		$missing = [];
		foreach ( $keys as $k ) {
			if ( array_key_exists( $k, $stored ) ) { $out[ $k ] = $stored[ $k ]; } else { $missing[] = $k; }
		}
		return [ 'ok' => true, 'option' => $option, 'values' => $out, 'missing' => $missing ];
	}

	/**
	 * POST /plugin-settings — body: { option, set:{…}, note? }
	 * Partial update: merges into the stored array and saves the whole thing, so a sanitize
	 * callback that blanks missing keys can't wipe the rest of the settings.
	 */
	public static function set_plugin_settings( WP_REST_Request $r ) {
		$option = (string) $r->get_param( 'option' );
		$check  = self::check_option_name( $option );
		if ( is_wp_error( $check ) ) { return $check; }

		$set = $r->get_param( 'set' );
		if ( ! is_array( $set ) || ! $set ) { return new WP_Error( 'missing', 'set must be a non-empty object of key => value.', [ 'status' => 400 ] ); }

		$stored = get_option( $option, [] );
		if ( ! is_array( $stored ) ) { $stored = []; }

		// Unknown keys are rejected outright — a typo must not silently add a dead setting.
		$known   = self::known_keys( $option, $stored );
		$unknown = array_values( array_diff( array_keys( $set ), $known ) );
		if ( $unknown ) {
			return new WP_Error( 'unknown_keys', 'Unknown setting key(s): ' . implode( ', ', $unknown ), [ 'status' => 400, 'unknown' => $unknown ] );
		}

		// Scalars, except settings that are lists in the plugin (e.g. imp_landing_pages: page IDs),
		// which take a flat list of numbers. JSON-bearing settings are strings and pass through as-is.
		$fn       = self::PLUGIN_OPTION_DEFAULTS[ $option ] ?? '';
		$defaults = ( $fn && function_exists( $fn ) ) ? (array) $fn() : [];
		$bad = [];
		foreach ( $set as $k => $v ) {
			$is_list = is_array( $defaults[ $k ] ?? null ) || is_array( $stored[ $k ] ?? null );
			if ( is_array( $v ) ) {
				$ok = $is_list && count( $v ) <= 200 && $v === array_values( $v ) && ! array_filter( $v, static function ( $x ) { return ! is_int( $x ) && ! ( is_string( $x ) && ctype_digit( $x ) ); } );
				if ( ! $ok ) { $bad[] = $k; }
			} elseif ( ! is_scalar( $v ) && null !== $v ) {
				$bad[] = $k;
			}
		}
		if ( $bad ) {
			return new WP_Error( 'bad_values', 'Values must be strings or numbers (lists of numbers only for list settings): ' . implode( ', ', $bad ), [ 'status' => 400 ] );
		}

		$set    = array_map( static function ( $v ) { return is_array( $v ) ? array_values( array_map( 'intval', $v ) ) : ( is_string( $v ) ? $v : ( is_bool( $v ) ? ( $v ? '1' : '0' ) : $v ) ); }, $set );
		$merged = array_merge( $stored, $set );

		self::push_backup( $option, $stored );
		self::silently( static function () use ( $option, $merged ) { update_option( $option, $merged ); } );

		// Read back: the plugin's sanitize callback may rewrite keys we never touched.
		$after = get_option( $option, [] );
		if ( ! is_array( $after ) ) { $after = []; }

		$collateral = [];
		foreach ( $stored as $k => $was ) {
			if ( array_key_exists( $k, $set ) ) { continue; }
			$now = $after[ $k ] ?? null;
			if ( ( is_scalar( $was ) || null === $was ) && ( is_scalar( $now ) || null === $now ) ) {
				if ( (string) $was !== (string) $now ) { $collateral[ $k ] = [ 'was' => $was, 'now' => $now ]; }
			} elseif ( wp_json_encode( $was ) !== wp_json_encode( $now ) ) {
				$collateral[ $k ] = [ 'was' => $was, 'now' => $now ];
			}
		}

		if ( $collateral ) {
			self::write_option_raw( $option, $stored );
			return new WP_Error(
				'collateral_change',
				'Saving changed ' . count( $collateral ) . ' setting(s) that were not sent, so the previous values were restored. Likely the plugin\'s sanitize callback.',
				[ 'status' => 409, 'changed_unexpectedly' => $collateral, 'restored' => true ]
			);
		}

		$changed = [];
		foreach ( $set as $k => $v ) {
			$was = $stored[ $k ] ?? null;
			$now = $after[ $k ] ?? null;
			if ( wp_json_encode( $was ) !== wp_json_encode( $now ) ) { $changed[ $k ] = [ 'was' => $was, 'now' => $now ]; }
		}

		self::log_settings_change( $option, $r, $changed ? 'Updated ' . implode( ', ', array_keys( $changed ) ) : 'No values changed' );
		return [ 'ok' => true, 'option' => $option, 'changed' => $changed, 'purged' => self::auto_purge( $r, [], false ) ];
	}

	/** POST /plugin-settings/restore — body: { option, note? } — puts back the newest backup. */
	public static function restore_plugin_settings( WP_REST_Request $r ) {
		$option = (string) $r->get_param( 'option' );
		$check  = self::check_option_name( $option );
		if ( is_wp_error( $check ) ) { return $check; }

		$stack = get_option( self::backup_key( $option ), [] );
		if ( ! is_array( $stack ) || ! $stack ) { return new WP_Error( 'no_backup', 'No backup stored for ' . $option, [ 'status' => 404 ] ); }

		$entry   = array_shift( $stack );
		$current = get_option( $option, [] );
		self::write_option_raw( $option, $entry['value'] );
		update_option( self::backup_key( $option ), $stack, false );

		$after   = get_option( $option, [] );
		$changed = [];
		foreach ( (array) $after as $k => $v ) {
			$was = is_array( $current ) ? ( $current[ $k ] ?? null ) : null;
			if ( wp_json_encode( $was ) !== wp_json_encode( $v ) ) { $changed[ $k ] = [ 'was' => $was, 'now' => $v ]; }
		}

		self::log_settings_change( $option, $r, 'Restored backup from ' . ( $entry['at'] ?? 'unknown time' ) );
		return [ 'ok' => true, 'option' => $option, 'restored_from' => $entry['at'] ?? null, 'changed' => $changed, 'backups_left' => count( $stack ), 'purged' => self::auto_purge( $r, [], false ) ];
	}

	/** Settings live in options, not posts, so log against the front page to keep one activity feed. */
	private static function log_settings_change( $option, WP_REST_Request $r, $summary ) {
		$note = sanitize_textarea_field( (string) $r->get_param( 'note' ) );
		$id   = (int) get_option( 'page_on_front' );
		$post = $id ? get_post( $id ) : null;
		if ( ! $post ) {
			$recent = get_posts( [ 'post_type' => 'page', 'post_status' => 'publish', 'numberposts' => 1, 'orderby' => 'modified', 'order' => 'DESC' ] );
			$post   = $recent[0] ?? null;
		}
		if ( $post ) { self::queue( $post, 'edited', array_filter( [ "Plugin settings ({$option}): {$summary}", $note ] ) ); }
	}

	/* ─── cache purging ─── */

	const PURGE_BUDGET = 20; // seconds, whole purge including verify

	/** Run $fn with any stray plugin output swallowed, so REST responses stay clean JSON. */
	private static function silently( callable $fn ) {
		ob_start();
		try {
			return $fn();
		} finally {
			ob_end_clean();
		}
	}

	/**
	 * Run one purger. Nothing it does can break the request.
	 * The callable returns null = not installed, true = purged, string = failed with that error,
	 * array = merged into the report row.
	 */
	private static function try_purge( $name, callable $fn ) {
		$row = [ 'purger' => $name ];
		ob_start();
		try {
			$res = $fn();
			if ( null === $res )        { $row['status'] = 'absent'; }
			elseif ( false === $res )   { $row['status'] = 'failed'; }
			elseif ( is_string( $res ) ){ $row['status'] = 'failed'; $row['error'] = $res; }
			elseif ( is_array( $res ) ) { $row = array_merge( $row, $res ); if ( empty( $row['status'] ) ) { $row['status'] = 'ok'; } }
			else                        { $row['status'] = 'ok'; }
		} catch ( \Throwable $e ) {
			$row['status'] = 'failed';
			$row['error']  = $e->getMessage();
		}
		ob_end_clean();
		return $row;
	}

	/** True when a cache plugin is present, judged by its own classes/functions or its purge hook. */
	private static function plugin_present( array $classes, array $functions = [], $hook = '' ) {
		foreach ( $classes as $c )   { if ( class_exists( $c ) ) { return true; } }
		foreach ( $functions as $f ) { if ( function_exists( $f ) ) { return true; } }
		return $hook && has_action( $hook );
	}

	/** Which purgers this site actually has — shown on the settings page. */
	public static function detected_purgers() {
		$found = [];
		if ( self::plugin_present( [ '\LiteSpeed\Core', 'LiteSpeed_Cache_API', 'LiteSpeed_Cache' ], [], 'litespeed_purge_all' ) ) { $found[] = 'LiteSpeed Cache'; }
		if ( self::plugin_present( [ '\SiteGround_Optimizer\Supercacher\Supercacher' ], [ 'sg_cachepress_purge_everything' ], 'siteground_optimizer_flush_cache' ) ) { $found[] = 'SiteGround Optimizer'; }
		if ( self::plugin_present( [ '\Elementor\Plugin' ] ) )                       { $found[] = 'Elementor CSS'; }
		if ( self::plugin_present( [], [ 'rocket_clean_domain' ] ) )                 { $found[] = 'WP Rocket'; }
		if ( self::plugin_present( [], [ 'w3tc_flush_all' ] ) )                      { $found[] = 'W3 Total Cache'; }
		if ( self::plugin_present( [], [ 'wp_cache_clear_cache' ] ) )                { $found[] = 'WP Super Cache'; }
		if ( isset( $GLOBALS['wp_fastest_cache'] ) )                                 { $found[] = 'WP Fastest Cache'; }
		if ( self::plugin_present( [ 'autoptimizeCache' ] ) )                        { $found[] = 'Autoptimize'; }
		if ( self::plugin_present( [ 'Breeze_Admin' ], [], 'breeze_clear_all_cache' ) ) { $found[] = 'Breeze'; }
		if ( self::plugin_present( [], [], 'cloudflare_purge_everything' ) )         { $found[] = 'Cloudflare'; }
		if ( self::plugin_present( [ 'Nginx_Helper' ], [], 'rt_nginx_helper_purge_all' ) ) { $found[] = 'Nginx Helper'; }
		if ( self::plugin_present( [ 'VarnishPurger' ], [], 'vhp_flush_all' ) )      { $found[] = 'Varnish HTTP Purge'; }
		if ( self::plugin_present( [ '\RankMath\Sitemap\Cache' ] ) )                 { $found[] = 'Rank Math sitemap'; }
		if ( wp_using_ext_object_cache() )                                           { $found[] = 'External object cache'; }
		return $found;
	}

	/** POST /purge — body: { ids?:[], urls?:[], all?:bool, verify?:bool } */
	public static function purge_endpoint( WP_REST_Request $r ) {
		$ids    = array_values( array_unique( array_filter( array_map( 'intval', (array) $r->get_param( 'ids' ) ) ) ) );
		$urls   = array_values( array_filter( array_map( 'esc_url_raw', (array) $r->get_param( 'urls' ) ) ) );
		$all    = null === $r->get_param( 'all' )    ? ( ! $ids && ! $urls ) : (bool) $r->get_param( 'all' );
		$verify = null === $r->get_param( 'verify' ) ? true : (bool) $r->get_param( 'verify' );
		return self::run_purge( $ids, $urls, $all, $verify );
	}

	/**
	 * Every purger we know, each independent. Never throws, never returns an error status:
	 * a failed purge must not make the edit that triggered it look failed.
	 *
	 * @param bool $touch Re-save the posts to fire host purge hooks. Skipped when the
	 *                    caller just saved them itself (wp_update_post already fired).
	 */
	public static function run_purge( array $ids = [], array $urls = [], $all = true, $verify = false, $touch = true ) {
		$t0    = microtime( true );
		$left  = static function () use ( $t0 ) { return self::PURGE_BUDGET - ( microtime( true ) - $t0 ); };
		$ran   = [];
		$posts = array_values( array_filter( array_map( 'get_post', $ids ) ) );

		foreach ( $posts as $p ) { $urls[] = get_permalink( $p ); }
		$urls = array_values( array_unique( array_filter( $urls ) ) );

		$purgers = [
			'object_cache' => static function () { wp_cache_flush(); return true; },

			'elementor_css' => static function () use ( $ids ) {
				if ( ! class_exists( '\Elementor\Plugin' ) ) { return null; }
				// A page's own styles live in its own file, so an edited page only needs its own records
				// dropped. Templates show up on many pages, and a purge with no IDs means everything.
				$shared = ! $ids;
				foreach ( $ids as $id ) {
					foreach ( [ '_elementor_css', '_elementor_element_cache', '_elementor_page_assets' ] as $k ) { delete_post_meta( $id, $k ); }
					if ( 'elementor_library' === get_post_type( $id ) ) { $shared = true; }
				}
				if ( ! $shared ) { return true; }
				$fm = \Elementor\Plugin::$instance->files_manager ?? null;
				if ( $fm && method_exists( $fm, 'clear_cache' ) ) { $fm->clear_cache(); }
				return true;
			},

			'litespeed' => static function () {
				if ( ! self::plugin_present( [ '\LiteSpeed\Core', 'LiteSpeed_Cache_API', 'LiteSpeed_Cache' ], [], 'litespeed_purge_all' ) ) { return null; }
				do_action( 'litespeed_purge_all' );
				if ( class_exists( 'LiteSpeed_Cache_API' ) && method_exists( 'LiteSpeed_Cache_API', 'purge_all' ) ) { LiteSpeed_Cache_API::purge_all(); }
				return true;
			},

			'sg_optimizer' => static function () {
				if ( ! self::plugin_present( [ '\SiteGround_Optimizer\Supercacher\Supercacher' ], [ 'sg_cachepress_purge_everything' ], 'siteground_optimizer_flush_cache' ) ) { return null; }
				if ( function_exists( 'sg_cachepress_purge_everything' ) ) { sg_cachepress_purge_everything(); }
				do_action( 'siteground_optimizer_flush_cache' );
				if ( method_exists( '\SiteGround_Optimizer\Supercacher\Supercacher', 'purge_cache' ) ) { \SiteGround_Optimizer\Supercacher\Supercacher::purge_cache(); }
				return true;
			},

			'wp_rocket' => static function () use ( $ids ) {
				if ( ! function_exists( 'rocket_clean_domain' ) ) { return null; }
				if ( $ids && function_exists( 'rocket_clean_post' ) ) { foreach ( $ids as $id ) { rocket_clean_post( $id ); } }
				rocket_clean_domain();
				return true;
			},

			'w3_total_cache'  => static function () { if ( ! function_exists( 'w3tc_flush_all' ) ) { return null; } w3tc_flush_all(); return true; },
			'wp_super_cache'  => static function () { if ( ! function_exists( 'wp_cache_clear_cache' ) ) { return null; } wp_cache_clear_cache(); return true; },

			'wp_fastest_cache' => static function () {
				$wpfc = $GLOBALS['wp_fastest_cache'] ?? null;
				if ( ! $wpfc || ! method_exists( $wpfc, 'deleteCache' ) ) { return null; }
				$wpfc->deleteCache( true );
				return true;
			},

			'autoptimize' => static function () {
				if ( ! class_exists( 'autoptimizeCache' ) || ! method_exists( 'autoptimizeCache', 'clearall' ) ) { return null; }
				autoptimizeCache::clearall();
				return true;
			},

			'breeze'       => static function () { if ( ! self::plugin_present( [ 'Breeze_Admin' ], [], 'breeze_clear_all_cache' ) ) { return null; } do_action( 'breeze_clear_all_cache' ); return true; },
			'cloudflare'   => static function () { if ( ! has_action( 'cloudflare_purge_everything' ) ) { return null; } do_action( 'cloudflare_purge_everything' ); return true; },
			'nginx_helper' => static function () { if ( ! self::plugin_present( [ 'Nginx_Helper' ], [], 'rt_nginx_helper_purge_all' ) ) { return null; } do_action( 'rt_nginx_helper_purge_all' ); return true; },
			'varnish'      => static function () { if ( ! self::plugin_present( [ 'VarnishPurger' ], [], 'vhp_flush_all' ) ) { return null; } do_action( 'vhp_flush_all' ); return true; },

			'rankmath_sitemap' => static function () {
				if ( ! class_exists( '\RankMath\Sitemap\Cache' ) ) { return null; }
				\RankMath\Sitemap\Cache::invalidate_storage();
				return true;
			},

			// Hosts with an nginx proxy and no plugin (SiteGround Dynamic Cache). Usually
			// refused from outside the proxy — record the code and carry on.
			'nginx_purge_request' => static function () use ( $urls, $all ) {
				$targets = $urls ? $urls : ( $all ? [ home_url( '/' ) ] : [] );
				if ( ! $targets ) { return null; }
				$codes = [];
				foreach ( array_slice( $targets, 0, 10 ) as $u ) {
					$resp    = wp_remote_request( $u, [ 'method' => 'PURGE', 'timeout' => 10, 'sslverify' => false ] );
					$codes[] = is_wp_error( $resp ) ? $resp->get_error_message() : wp_remote_retrieve_response_code( $resp );
				}
				$ok = (bool) array_filter( $codes, static function ( $c ) { return is_numeric( $c ) && $c >= 200 && $c < 300; } );
				return [ 'status' => $ok ? 'ok' : 'failed', 'codes' => $codes ];
			},

			'opcache' => static function () {
				if ( ! function_exists( 'opcache_reset' ) ) { return null; }
				$disabled = array_map( 'trim', explode( ',', (string) ini_get( 'disable_functions' ) ) );
				if ( in_array( 'opcache_reset', $disabled, true ) ) { return null; }
				// Off for this handler, or locked down with opcache.restrict_api — not a failure.
				$status = function_exists( 'opcache_get_status' ) ? @opcache_get_status( false ) : null; // phpcs:ignore
				if ( is_array( $status ) && empty( $status['opcache_enabled'] ) ) { return null; }
				return opcache_reset() ? true : [ 'status' => 'absent', 'reason' => 'OPcache is not resettable from here' ];
			},

			// Last, and the only one proven to work on hosts whose purge runs on post save.
			'wp_update_post' => static function () use ( $posts, $all, $touch ) {
				if ( ! $touch ) { return [ 'status' => 'skipped', 'reason' => 'post was just saved by this request' ]; }
				$targets = $posts;
				if ( ! $targets && $all ) {
					$front = (int) get_option( 'page_on_front' );
					if ( $front ) { $targets = array_filter( [ get_post( $front ) ] ); }
					if ( ! $targets ) {
						$targets = get_posts( [ 'post_type' => [ 'page', 'post' ], 'post_status' => 'publish', 'numberposts' => 1, 'orderby' => 'modified', 'order' => 'DESC' ] );
					}
				}
				if ( ! $targets ) { return null; }
				$done = [];
				foreach ( $targets as $p ) {
					$res = wp_update_post( [ 'ID' => $p->ID ], true );
					if ( ! is_wp_error( $res ) ) { $done[] = $p->ID; }
				}
				return $done ? [ 'status' => 'ok', 'ids' => $done ] : 'wp_update_post failed';
			},
		];

		foreach ( $purgers as $name => $fn ) {
			if ( $left() <= 1 ) { $ran[] = [ 'purger' => $name, 'status' => 'skipped', 'reason' => 'time budget reached' ]; continue; }
			$ran[] = self::try_purge( $name, $fn );
		}

		$out = [
			'ok'  => (bool) array_filter( $ran, static function ( $r ) { return 'ok' === $r['status']; } ),
			'ran' => $ran,
		];

		if ( $verify && $left() > 3 ) {
			$url  = $posts ? get_permalink( $posts[0] ) : home_url( '/' );
			$resp = wp_remote_get( $url, [ 'timeout' => 10, 'sslverify' => false, 'headers' => [ 'Cache-Control' => 'no-cache' ] ] );
			if ( is_wp_error( $resp ) ) {
				$out['verify'] = [ 'url' => $url, 'error' => $resp->get_error_message() ];
			} else {
				$check = [ 'url' => $url, 'http' => wp_remote_retrieve_response_code( $resp ) ];
				foreach ( [ 'x-proxy-cache', 'x-litespeed-cache', 'cf-cache-status', 'x-cache', 'x-sg-cache' ] as $h ) {
					$v = wp_remote_retrieve_header( $resp, $h );
					if ( $v ) { $check[ $h ] = is_array( $v ) ? implode( ', ', $v ) : $v; }
				}
				$out['verify'] = $check;
			}
		} elseif ( $verify ) {
			$out['verify'] = [ 'status' => 'skipped', 'reason' => 'time budget reached' ];
		}

		foreach ( $posts as $p ) { self::queue( $p, 'edited', [ 'Cache purged' ] ); }
		return $out;
	}

	/** Purge after a write, unless the caller passed "purge": false. Returns a compact summary. */
	private static function auto_purge( WP_REST_Request $r, array $ids, $touch = false ) {
		if ( false === filter_var( $r->get_param( 'purge' ) ?? true, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE ) ) { return [ 'skipped' => true ]; }
		$report  = self::silently( static function () use ( $ids, $touch ) { return self::run_purge( $ids, [], false, false, $touch ); } );
		$summary = [];
		foreach ( $report['ran'] as $row ) {
			if ( 'absent' !== $row['status'] ) { $summary[ $row['purger'] ] = $row['status']; }
		}
		return $summary;
	}

	/** POST /cache/flush — clears RankMath sitemap cache, SiteGround cache, Elementor CSS and the object cache where present. */
	public static function flush_caches() {
		$done = [];
		if ( class_exists( '\RankMath\Sitemap\Cache' ) ) { \RankMath\Sitemap\Cache::invalidate_storage(); $done[] = 'rankmath-sitemap'; }
		if ( class_exists( '\Elementor\Plugin' ) ) { \Elementor\Plugin::$instance->files_manager->clear_cache(); $done[] = 'elementor-css'; }
		if ( function_exists( 'sg_cachepress_purge_everything' ) ) { sg_cachepress_purge_everything(); $done[] = 'siteground'; }
		wp_cache_flush(); $done[] = 'object-cache';
		return [ 'ok' => true, 'flushed' => $done ];
	}

	/* ─── media ─── */

	private static function media_includes() {
		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/media.php';
		require_once ABSPATH . 'wp-admin/includes/image.php';
	}

	private static function media_result( $id, $existing = false ) {
		$meta = wp_get_attachment_metadata( $id );
		return [
			'ok'       => true,
			'id'       => $id,
			'url'      => wp_get_attachment_url( $id ),
			'width'    => $meta['width']  ?? null,
			'height'   => $meta['height'] ?? null,
			'existing' => $existing,
		];
	}

	/** Shared by sideload + upload: turn a temp file into an attachment. */
	private static function attach_file( $tmp, $filename, WP_REST_Request $r, $source_url = '' ) {
		$file = [ 'name' => sanitize_file_name( $filename ), 'tmp_name' => $tmp ];
		$id   = media_handle_sideload( $file, 0, sanitize_text_field( (string) $r->get_param( 'title' ) ) ?: null );
		if ( is_wp_error( $id ) ) { @unlink( $tmp ); return $id; }
		$alt = sanitize_text_field( (string) $r->get_param( 'alt' ) );
		if ( $alt !== '' )        { update_post_meta( $id, '_wp_attachment_image_alt', $alt ); }
		if ( $source_url !== '' ) { update_post_meta( $id, '_cb_source_url', esc_url_raw( $source_url ) ); }
		if ( ! wp_get_attachment_metadata( $id ) ) {
			wp_update_attachment_metadata( $id, wp_generate_attachment_metadata( $id, get_attached_file( $id ) ) );
		}
		return self::media_result( $id );
	}

	/** GET /media?search=&limit= */
	public static function list_media( WP_REST_Request $r ) {
		$q   = new WP_Query( [ 'post_type' => 'attachment', 'post_status' => 'inherit', 'posts_per_page' => min( 500, (int) ( $r->get_param( 'limit' ) ?: 100 ) ), 's' => (string) $r->get_param( 'search' ), 'orderby' => 'ID', 'order' => 'DESC' ] );
		$out = [];
		foreach ( $q->posts as $p ) {
			$out[] = [ 'id' => $p->ID, 'title' => $p->post_title, 'url' => wp_get_attachment_url( $p->ID ), 'mime' => $p->post_mime_type ];
		}
		return $out;
	}

	/** POST /media/sideload — body: { url, filename?, title?, alt? } */
	public static function media_sideload( WP_REST_Request $r ) {
		$url = esc_url_raw( (string) $r->get_param( 'url' ) );
		if ( ! $url || ! wp_http_validate_url( $url ) ) { return new WP_Error( 'bad_url', 'A valid public url is required.', [ 'status' => 400 ] ); }
		$dupe = get_posts( [ 'post_type' => 'attachment', 'post_status' => 'inherit', 'meta_key' => '_cb_source_url', 'meta_value' => $url, 'fields' => 'ids', 'numberposts' => 1 ] );
		if ( $dupe ) { return self::media_result( $dupe[0], true ); }
		self::media_includes();
		$tmp = download_url( $url, 60 );
		if ( is_wp_error( $tmp ) ) { return $tmp; }
		$name = (string) $r->get_param( 'filename' ) ?: basename( (string) wp_parse_url( $url, PHP_URL_PATH ) );
		return self::attach_file( $tmp, $name, $r, $url );
	}

	/** POST /media/upload — body: { filename, content_b64, title?, alt? } — WAF-safe fallback */
	public static function media_upload( WP_REST_Request $r ) {
		$name = (string) $r->get_param( 'filename' );
		$data = base64_decode( (string) $r->get_param( 'content_b64' ), true );
		if ( ! $name || $data === false || $data === '' ) { return new WP_Error( 'bad', 'filename and content_b64 are required.', [ 'status' => 400 ] ); }
		self::media_includes();
		$tmp = wp_tempnam( $name );
		if ( ! $tmp || false === file_put_contents( $tmp, $data ) ) { return new WP_Error( 'tmp', 'Could not write temp file.', [ 'status' => 500 ] ); }
		return self::attach_file( $tmp, $name, $r );
	}

	/* ─── activity log ─── */

	private static $queue     = [];
	private static $note      = '';
	private static $in_bridge = false;

	private static function trackable( $post ) {
		return $post instanceof WP_Post
			&& in_array( $post->post_type, [ 'page', 'post' ], true )
			&& ! in_array( $post->post_status, [ 'auto-draft', 'inherit' ], true )
			&& ! wp_is_post_revision( $post )
			&& ! wp_is_post_autosave( $post )
			&& ! ( defined( 'WP_IMPORTING' ) && WP_IMPORTING );
	}

	private static function source() {
		if ( self::$in_bridge ) { return 'claude'; }
		if ( wp_doing_ajax() && ( $_REQUEST['action'] ?? '' ) === 'elementor_ajax' ) { return 'elementor'; } // phpcs:ignore
		return is_user_logged_in() ? 'wp-admin' : 'other';
	}

	private static function clip( $text, $max ) {
		$text = trim( preg_replace( '/\s+/', ' ', (string) $text ) );
		return mb_strlen( $text ) > $max ? mb_substr( $text, 0, $max - 1 ) . '…' : $text;
	}

	private static function queue( $post, $action, array $changes = [] ) {
		if ( ! self::trackable( $post ) ) { return; }
		$id  = $post->ID;
		$src = self::source();
		$cur = self::$queue[ $id ] ?? null;
		self::$queue[ $id ] = [
			'action'    => ( $cur && $cur['action'] === 'created' ) ? 'created' : $action,
			'source'    => $cur && $cur['source'] === 'claude' ? 'claude' : $src,
			'user'      => $src === 'claude' ? '' : wp_get_current_user()->display_name,
			'post_id'   => $id,
			'post_type' => $post->post_type,
			'status'    => $post->post_status,
			'title'     => $post->post_title,
			'link'      => get_permalink( $id ) ?: '',
			'edit_link' => admin_url( 'post.php?post=' . $id . '&action=edit' ),
			'note'      => self::$note,
			'changes'   => array_values( array_unique( array_merge( $cur['changes'] ?? [], $changes ) ) ),
		];
	}

	public static function track_insert( $post_id, $post, $update ) {
		if ( ! $update ) { self::queue( $post, 'created', [ $post->post_status === 'publish' ? 'Published' : 'Saved as ' . $post->post_status ] ); }
	}

	public static function track_update( $post_id, $after, $before ) {
		if ( in_array( $before->post_status, [ 'auto-draft', 'new' ], true ) ) {
			self::queue( $after, 'created', [ $after->post_status === 'publish' ? 'Published' : 'Saved as ' . $after->post_status ] );
			return;
		}
		$changes = self::describe_changes( $before, $after );
		if ( $changes ) { self::queue( $after, 'edited', $changes ); }
	}

	public static function track_elementor( $document ) {
		if ( method_exists( $document, 'get_main_post' ) ) {
			self::queue( $document->get_main_post(), 'edited', [ 'Layout updated in Elementor' ] );
		}
	}

	/** Human-readable summary of what changed between two versions of a post. */
	private static function describe_changes( WP_Post $before, WP_Post $after ) {
		$out    = [];
		$labels = [ 'publish' => 'Published', 'draft' => 'Draft', 'pending' => 'Pending review', 'private' => 'Private', 'future' => 'Scheduled', 'trash' => 'Trash' ];
		if ( $before->post_title !== $after->post_title ) {
			$out[] = 'Title: "' . self::clip( $before->post_title, 80 ) . '" → "' . self::clip( $after->post_title, 80 ) . '"';
		}
		if ( $before->post_status !== $after->post_status ) {
			$out[] = 'Status: ' . ( $labels[ $before->post_status ] ?? $before->post_status ) . ' → ' . ( $labels[ $after->post_status ] ?? $after->post_status );
		}
		if ( $before->post_name && $after->post_name && $before->post_name !== $after->post_name ) {
			$out[] = 'URL: /' . $before->post_name . '/ → /' . $after->post_name . '/';
		}
		if ( $before->post_parent !== $after->post_parent ) {
			$out[] = 'Parent page changed';
		}
		if ( $before->post_excerpt !== $after->post_excerpt ) {
			$out[] = 'Excerpt updated';
		}
		if ( $before->post_content !== $after->post_content ) {
			$split = static function ( $html ) {
				$html = preg_replace( '#<br\s*/?>|</(p|div|li|h[1-6]|td|th|section|blockquote)>#i', "\n", strip_shortcodes( $html ) );
				$text = html_entity_decode( wp_strip_all_tags( $html ), ENT_QUOTES );
				return array_values( array_filter( array_map( 'trim', preg_split( '/(?<=[.!?])\s+|\R+/u', $text ) ) ) );
			};
			$old   = $split( $before->post_content );
			$new   = $split( $after->post_content );
			$added = array_values( array_diff( $new, $old ) );
			$gone  = array_values( array_diff( $old, $new ) );
			$words = str_word_count( implode( ' ', $new ) ) - str_word_count( implode( ' ', $old ) );
			if ( ! $added && ! $gone ) {
				$out[] = 'Layout / formatting changed (text unchanged)';
			} else {
				$out[] = sprintf( 'Content updated: %d section%s added, %d removed (%s%d words)', count( $added ), count( $added ) === 1 ? '' : 's', count( $gone ), $words >= 0 ? '+' : '−', abs( $words ) );
				if ( $added ) { $out[] = 'New text: "' . self::clip( $added[0], 140 ) . '"'; }
				if ( $gone )  { $out[] = 'Removed text: "' . self::clip( $gone[0], 140 ) . '"'; }
			}
		}
		return $out;
	}

	/** Send queued events after the response is out; keep failures for the next request. */
	public static function flush_log() {
		$pending = get_option( 'cb_log_retry', [] );
		if ( ! self::$queue && ! $pending ) { return; }
		// Refresh links: permalinks for brand-new posts can change during the request.
		foreach ( self::$queue as $id => &$e ) { $e['link'] = get_permalink( $id ) ?: $e['link']; $e['title'] = get_the_title( $id ) ?: $e['title']; }
		unset( $e );
		$events      = array_merge( is_array( $pending ) ? $pending : [], array_values( self::$queue ) );
		self::$queue = [];
		if ( ! $events ) { return; }

		if ( function_exists( 'fastcgi_finish_request' ) )   { fastcgi_finish_request(); }
		elseif ( function_exists( 'litespeed_finish_request' ) ) { litespeed_finish_request(); }

		$resp = wp_remote_post( self::LOG_URL, [
			'timeout' => 5,
			'headers' => [ 'X-CB-Key' => self::UPDATE_KEY, 'Content-Type' => 'application/json' ],
			'body'    => wp_json_encode( [ 'site' => home_url(), 'site_name' => get_bloginfo( 'name' ), 'events' => array_slice( $events, 0, 50 ) ] ),
		] );
		$ok = ! is_wp_error( $resp ) && 200 === wp_remote_retrieve_response_code( $resp );
		$left = $ok ? array_slice( $events, 50 ) : array_slice( $events, -100 );
		if ( $left || $pending ) { update_option( 'cb_log_retry', $left, false ); }
	}

	/* ─── helpers ─── */

	/**
	 * Accepts HTML as base64 in content_b64 (bypasses WAF XSS detection),
	 * or falls back to raw content param.
	 */
	private static function content( WP_REST_Request $r, $raw = false ) {
		// $raw: the target is a locked HTML page, whose icons/scripts kses would strip (and the lock then refuse).
		$clean = $raw ? static function ( $h ) { return (string) $h; } : 'wp_kses_post';
		$b64 = $r->get_param( 'content_b64' );
		if ( $b64 ) {
			$decoded = base64_decode( $b64, true );
			return $decoded !== false ? $clean( $decoded ) : '';
		}
		return $clean( $r->get_param( 'content' ) ?: '' );
	}

	private static function safe_status( $s ) {
		return in_array( $s, [ 'publish', 'draft', 'private' ], true ) ? $s : 'draft';
	}

	/* ─── private auto-updater ─── */

	private static function release( $fresh = false ) {
		if ( ! $fresh ) {
			$cached = get_transient( 'cb_release' );
			if ( $cached !== false ) { return $cached ?: null; }
		}
		$resp = wp_remote_get( self::UPDATE_URL, [
			'timeout' => 10,
			'headers' => [
				'X-CB-Key'     => self::UPDATE_KEY,
				'X-CB-Site'    => home_url(),
				'X-CB-Name'    => get_bloginfo( 'name' ),
				'X-CB-Version' => CB_VERSION,
			],
		] );
		if ( is_wp_error( $resp ) || 200 !== wp_remote_retrieve_response_code( $resp ) ) {
			set_transient( 'cb_release', '', 30 * MINUTE_IN_SECONDS );
			return null;
		}
		$data = json_decode( wp_remote_retrieve_body( $resp ), true );
		if ( empty( $data['version'] ) || empty( $data['package'] ) ) { return null; }
		// Package links are signed for 7 days, so a long cache never holds a dead link.
		// Caching for 12h instead of 30min cuts update-server calls ~24x per site.
		// The server may suggest its own TTL via cache_seconds; clamp it to 1h–24h.
		$ttl = 12 * HOUR_IN_SECONDS;
		if ( ! empty( $data['cache_seconds'] ) && is_numeric( $data['cache_seconds'] ) ) {
			$ttl = min( DAY_IN_SECONDS, max( HOUR_IN_SECONDS, (int) $data['cache_seconds'] ) );
		}
		set_transient( 'cb_release', $data, $ttl );
		return $data;
	}

	public static function check_update( $transient ) {
		if ( empty( $transient->checked ) ) { return $transient; }
		// "Check again" on the Updates screen must bypass the 12h cache.
		$release = self::release( self::forcing_check() );
		if ( ! $release ) { return $transient; }
		$slug = plugin_basename( CB_FILE );
		$item = (object) [
			'id'          => $slug,
			'slug'        => dirname( $slug ),
			'plugin'      => $slug,
			'new_version' => $release['version'],
			'url'         => self::HOMEPAGE,
			'package'     => $release['package'],
		];
		if ( version_compare( $release['version'], CB_VERSION, '>' ) ) {
			$transient->response[ $slug ] = $item;
		} else {
			$transient->no_update[ $slug ] = $item;
		}
		return $transient;
	}

	/** True when the admin clicked "Check again" (update-core.php?force-check=1). */
	private static function forcing_check() {
		return ! empty( $_GET['force-check'] ) && is_admin(); // phpcs:ignore WordPress.Security.NonceVerification
	}

	public static function plugin_info( $result, $action, $args ) {
		if ( $action !== 'plugin_information' ) { return $result; }
		if ( $args->slug !== dirname( plugin_basename( CB_FILE ) ) ) { return $result; }
		$release = self::release();
		return (object) [
			'name'          => 'Claude Bridge',
			'slug'          => dirname( plugin_basename( CB_FILE ) ),
			'version'       => $release['version'] ?? CB_VERSION,
			'author'        => '<a href="' . self::HOMEPAGE . '">Adel Emad</a>',
			'homepage'      => self::HOMEPAGE,
			'download_link' => $release['package'] ?? '',
			'sections'      => [ 'description' => nl2br( esc_html( $release['notes'] ?? 'REST API bridge for Claude Code.' ) ) ],
		];
	}

	public static function after_install( $response, $hook_extra, $result ) {
		global $wp_filesystem;
		if ( empty( $hook_extra['plugin'] ) || $hook_extra['plugin'] !== plugin_basename( CB_FILE ) ) { return $response; }
		$dest = WP_PLUGIN_DIR . '/' . dirname( plugin_basename( CB_FILE ) );
		if ( untrailingslashit( $result['destination'] ) !== untrailingslashit( $dest ) ) {
			$wp_filesystem->move( $result['destination'], $dest, true );
			$result['destination'] = $dest;
		}
		activate_plugin( plugin_basename( CB_FILE ) );
		return $result;
	}

	/** Always auto-update this plugin — no clicks needed on any site. */
	public static function force_auto_update( $update, $item ) {
		return ( isset( $item->plugin ) && $item->plugin === plugin_basename( CB_FILE ) ) ? true : $update;
	}

	public static function auto_update_label( $html, $plugin_file ) {
		return $plugin_file === plugin_basename( CB_FILE ) ? esc_html( 'Auto-updates always on' ) : $html;
	}

	/* ─── own-plugin updates (allowlisted) ─── */

	/**
	 * The only plugins these endpoints will ever touch: Adel's own, matched by name AND author
	 * so a renamed install folder still matches but no third-party plugin ever can.
	 */
	const OWN_PLUGINS = [ 'Contact Form + GoHighLevel', 'CFT Group Forms', 'AutoShippers Forms' ];
	const OWN_AUTHOR  = 'Adel Emad';

	private static function upgrade_includes() {
		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		require_once ABSPATH . 'wp-admin/includes/misc.php';
		require_once ABSPATH . 'wp-admin/includes/update.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
	}

	/** Installed allowlisted plugins → [ basename => header data ]. */
	private static function find_own_plugins() {
		self::upgrade_includes();
		$found = [];
		foreach ( get_plugins() as $basename => $data ) {
			if ( in_array( $data['Name'] ?? '', self::OWN_PLUGINS, true ) && self::OWN_AUTHOR === wp_strip_all_tags( $data['Author'] ?? '' ) ) {
				$found[ $basename ] = $data;
			}
		}
		return $found;
	}

	/** Re-run every plugin's own updater so "update available" is current. */
	private static function refresh_update_data() {
		self::force_update_checkers();
		delete_site_transient( 'update_plugins' );
		self::silently( static function () { wp_update_plugins(); } );
		return get_site_transient( 'update_plugins' );
	}

	/**
	 * Plugins that update from GitHub use "Plugin Update Checker", which only asks GitHub every
	 * 12 hours and remembers the answer — so a new release stays invisible until then. Ask every
	 * such checker on the site to look again now. Read-only: it only fetches release info.
	 */
	private static function force_update_checkers() {
		foreach ( array_keys( $GLOBALS ) as $name ) {
			$v = $GLOBALS[ $name ] ?? null;
			if ( ! is_object( $v ) || false === stripos( get_class( $v ), 'PluginUpdateChecker' ) || ! method_exists( $v, 'checkForUpdates' ) ) { continue; }
			try { self::silently( static function () use ( $v ) { $v->checkForUpdates(); } ); } catch ( \Throwable $e ) { /* one checker failing must not stop the rest */ }
		}
	}

	private static function own_plugin_rows( $updates ) {
		$rows = [];
		foreach ( self::find_own_plugins() as $basename => $data ) {
			$offer  = $updates->response[ $basename ] ?? null;
			$rows[] = [
				'plugin'    => $basename,
				'name'      => $data['Name'],
				'version'   => $data['Version'],
				'active'    => is_plugin_active( $basename ),
				'available' => $offer && version_compare( $offer->new_version, $data['Version'], '>' ) ? $offer->new_version : null,
			];
		}
		return $rows;
	}

	/**
	 * Does the home page still render? A status code alone isn't enough: a broken plugin can
	 * print an error with HTTP 200. Healthy = 2xx/3xx, a complete page, no WP critical error.
	 */
	private static function site_health() {
		$r = wp_remote_get( add_query_arg( 'cb_health', time(), home_url( '/' ) ), [
			'timeout' => 20, 'sslverify' => false, 'headers' => [ 'Cache-Control' => 'no-cache' ],
		] );
		if ( is_wp_error( $r ) ) { return [ 'healthy' => false, 'http' => 0, 'reason' => $r->get_error_message() ]; }
		$code     = (int) wp_remote_retrieve_response_code( $r );
		$body     = (string) wp_remote_retrieve_body( $r );
		$critical = false !== stripos( $body, 'critical error' );
		$complete = false !== stripos( $body, '</html>' );
		$healthy  = $code >= 200 && $code < 400 && ! $critical && $complete;
		$reason   = $healthy ? '' : ( $critical ? 'WordPress critical error' : ( $complete ? "HTTP {$code}" : 'page did not finish rendering' ) );
		return [ 'healthy' => $healthy, 'http' => $code, 'reason' => $reason ];
	}

	/**
	 * Backups live in their own folder, NOT wp-content/upgrade — WordPress empties that folder
	 * before every install, which would destroy the backup mid-update. Stored as a zip so the
	 * copy can't be executed from the web, with the folder locked down as well.
	 */
	private static function backup_folder() {
		$dir = WP_CONTENT_DIR . '/cb-backups';
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
			@file_put_contents( $dir . '/index.php', "<?php // Silence is golden.\n" ); // phpcs:ignore
			@file_put_contents( $dir . '/.htaccess', "Require all denied\nDeny from all\n" ); // phpcs:ignore
		}
		return $dir;
	}

	private static function zip_folder( $src, $zip_path ) {
		$base = dirname( $src );
		if ( class_exists( 'ZipArchive' ) ) {
			$zip = new ZipArchive();
			if ( true !== $zip->open( $zip_path, ZipArchive::CREATE | ZipArchive::OVERWRITE ) ) { return false; }
			$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $src, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST );
			$zip->addEmptyDir( basename( $src ) );
			foreach ( $it as $f ) {
				$rel = substr( $f->getPathname(), strlen( $base ) + 1 );
				$f->isDir() ? $zip->addEmptyDir( $rel ) : $zip->addFile( $f->getPathname(), $rel );
			}
			return $zip->close() && filesize( $zip_path ) > 0;
		}
		require_once ABSPATH . 'wp-admin/includes/class-pclzip.php';
		$pz = new PclZip( $zip_path );
		return 0 !== $pz->create( $src, PCLZIP_OPT_REMOVE_PATH, $base ) && filesize( $zip_path ) > 0;
	}

	/** Zip a plugin's folder aside so a bad update can be undone. Returns the zip path or null. */
	private static function backup_plugin( $basename ) {
		$folder = dirname( $basename );
		if ( '.' === $folder || ! WP_Filesystem() ) { return null; }
		$zip = self::backup_folder() . '/' . sanitize_file_name( $folder ) . '-' . time() . '.zip';
		if ( ! self::zip_folder( WP_PLUGIN_DIR . '/' . $folder, $zip ) ) { @unlink( $zip ); return null; } // phpcs:ignore
		return $zip;
	}

	/**
	 * Put the backed-up version back. The broken copy is moved aside first and only deleted
	 * once the old version is safely in place — if anything fails it goes back where it was,
	 * so the plugin folder can never end up missing.
	 */
	private static function restore_plugin( $basename, $zip ) {
		global $wp_filesystem;
		if ( ! $zip || ! file_exists( $zip ) || ! WP_Filesystem() ) { return false; }
		$dest  = WP_PLUGIN_DIR . '/' . dirname( $basename );
		$aside = $dest . '.cb-broken-' . time();
		if ( ! $wp_filesystem->move( $dest, $aside, true ) ) { return false; }

		$ok = unzip_file( $zip, WP_PLUGIN_DIR );
		if ( is_wp_error( $ok ) || ! file_exists( WP_PLUGIN_DIR . '/' . $basename ) ) {
			$wp_filesystem->delete( $dest, true );
			$wp_filesystem->move( $aside, $dest, true );
			wp_clean_plugins_cache();
			return false;
		}
		$wp_filesystem->delete( $aside, true );
		@unlink( $zip ); // phpcs:ignore
		wp_clean_plugins_cache();
		return true;
	}

	/** GET /plugins?refresh=1 — your plugins on this site, with any update their updater offers. */
	public static function own_plugins( WP_REST_Request $r ) {
		self::upgrade_includes();
		$updates = $r->get_param( 'refresh' ) ? self::refresh_update_data() : get_site_transient( 'update_plugins' );
		return [ 'ok' => true, 'bridge' => CB_VERSION, 'plugins' => self::own_plugin_rows( $updates ?: new stdClass() ) ];
	}

	/**
	 * POST /plugins/update — body: { plugins?: [basename,…], note? }
	 * Updates allowlisted plugins to the version WordPress already has on offer from each
	 * plugin's own updater — exactly what clicking "Update" in wp-admin does. Never accepts a
	 * package or URL. Afterwards loads the home page to catch an update that breaks the site.
	 */
	public static function update_own_plugins( WP_REST_Request $r ) {
		self::upgrade_includes();
		$own     = self::find_own_plugins();
		$wanted  = array_filter( (array) $r->get_param( 'plugins' ) );
		$targets = $wanted ? array_intersect( array_keys( $own ), $wanted ) : array_keys( $own );
		$updates = self::refresh_update_data();
		$results = [];
		$stop    = false;
		if ( ! is_object( $updates ) ) { $updates = new stdClass(); }

		$pending = array_filter( $targets, static function ( $b ) use ( $updates, $own ) {
			$o = $updates->response[ $b ] ?? null;
			return $o && version_compare( $o->new_version, $own[ $b ]['Version'], '>' );
		} );
		// If the site is already broken, an update would get the blame and might make it worse.
		if ( $pending ) {
			$pre = self::site_health();
			if ( ! $pre['healthy'] ) {
				return [ 'ok' => false, 'skipped' => true, 'reason' => 'Site was not healthy before updating (' . $pre['reason'] . ') — nothing was changed.', 'results' => [] ];
			}
		}

		foreach ( $targets as $basename ) {
			if ( $stop ) {
				$results[] = [ 'plugin' => $basename, 'name' => $own[ $basename ]['Name'], 'status' => 'not_attempted', 'error' => 'Stopped: an earlier update left the site unhealthy.' ];
				continue;
			}
			// Each upgrade clears WordPress's list of available updates; put ours back first.
			set_site_transient( 'update_plugins', $updates );
			$before = $own[ $basename ]['Version'];
			$offer  = $updates->response[ $basename ] ?? null;
			if ( ! $offer || ! version_compare( $offer->new_version, $before, '>' ) ) {
				$results[] = [ 'plugin' => $basename, 'name' => $own[ $basename ]['Name'], 'status' => 'current', 'version' => $before ];
				continue;
			}
			$was_active = is_plugin_active( $basename );
			$backup     = self::backup_plugin( $basename );
			$upgrader   = new Plugin_Upgrader( new Automatic_Upgrader_Skin() );
			$res        = self::silently( static function () use ( $upgrader, $basename ) { return $upgrader->upgrade( $basename ); } );

			wp_clean_plugins_cache();
			$after = get_plugin_data( WP_PLUGIN_DIR . '/' . $basename, false, false )['Version'] ?? $before;
			if ( $was_active && ! is_plugin_active( $basename ) ) {
				self::silently( static function () use ( $basename ) { activate_plugin( $basename ); } );
			}

			$ok     = ! is_wp_error( $res ) && $res && version_compare( $after, $before, '>' );
			$row    = [
				'plugin' => $basename,
				'name'   => $own[ $basename ]['Name'],
				'status' => $ok ? 'updated' : 'failed',
				'from'   => $before,
				'to'     => $after,
				'error'  => $ok ? null : ( is_wp_error( $res ) ? $res->get_error_message() : implode( ' ', array_map( 'wp_strip_all_tags', (array) $upgrader->skin->get_upgrade_messages() ) ) ),
			];

			// Check after each plugin so a breakage is pinned to the one that caused it, and undone.
			if ( $ok ) {
				$health = self::site_health();
				if ( ! $health['healthy'] ) {
					$restored = $backup && self::restore_plugin( $basename, $backup );
					if ( $restored && $was_active && ! is_plugin_active( $basename ) ) {
						self::silently( static function () use ( $basename ) { activate_plugin( $basename ); } );
					}
					$backup        = null;
					$again         = self::site_health();
					if ( ! $again['healthy'] ) { $stop = true; }
					$row['status'] = $restored ? 'rolled_back' : 'broke_site';
					$row['to']     = $restored ? $before : $after;
					$row['error']  = 'Site broke after updating (' . $health['reason'] . ').' . ( $restored
						? ' Restored ' . $before . ( $again['healthy'] ? ' — site is healthy again.' : ' — but the site is STILL not healthy: ' . $again['reason'] )
						: ' Could not restore the previous version automatically — fix by hand.' );
					if ( ! $restored ) { $stop = true; }
				}
			}
			if ( $backup ) { @unlink( $backup ); } // phpcs:ignore
			$row['active'] = is_plugin_active( $basename );
			$results[]     = $row;
		}

		$changed = array_filter( $results, static function ( $x ) { return 'updated' === $x['status']; } );
		$bad     = array_filter( $results, static function ( $x ) { return ! in_array( $x['status'], [ 'updated', 'current' ], true ); } );
		$out     = [ 'ok' => ! $bad, 'results' => array_values( $results ) ];

		if ( $changed ) {
			$out['site_check'] = self::site_health();
			$out['purged']     = self::auto_purge( $r, [], false );
			$front = (int) get_option( 'page_on_front' );
			if ( $front && get_post( $front ) ) {
				self::queue( get_post( $front ), 'edited', array_merge( [ 'Plugins updated' ], array_map( static function ( $x ) { return "{$x['name']} {$x['from']} → {$x['to']}"; }, $changed ) ) );
			}
		}
		return $out;
	}

	/** POST /self-update — install the latest release right now instead of waiting for WP cron. */
	/**
	 * Update Claude Bridge itself — safely. One update at a time (the daily check and a manual
	 * update must never race on the same folder), a zip backup first, and a check afterwards:
	 * if the plugin file is missing once WordPress says it's done, the backup goes straight back.
	 */
	public static function self_update() {
		$release = self::release( true );
		if ( ! $release ) { return new WP_Error( 'no_release', 'Update server unreachable.', [ 'status' => 502 ] ); }
		if ( ! version_compare( $release['version'], CB_VERSION, '>' ) ) {
			return [ 'ok' => true, 'updated' => false, 'version' => CB_VERSION ];
		}
		if ( get_transient( 'cb_self_update_lock' ) ) {
			return new WP_Error( 'busy', 'An update is already running on this site — try again in a few minutes.', [ 'status' => 409 ] );
		}
		set_transient( 'cb_self_update_lock', time(), 10 * MINUTE_IN_SECONDS );
		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		$slug = plugin_basename( CB_FILE );
		$zip  = self::backup_plugin( $slug );
		try {
			$res = self::self_update_run( $release );
		} catch ( \Throwable $e ) {
			$res = new WP_Error( 'update_failed', 'Update crashed: ' . substr( $e->getMessage(), 0, 200 ), [ 'status' => 500 ] );
		}
		wp_clean_plugins_cache( true );
		$there = file_exists( WP_PLUGIN_DIR . '/' . $slug ) ? $slug : ( file_exists( WP_PLUGIN_DIR . '/claude-bridge/claude-bridge.php' ) ? 'claude-bridge/claude-bridge.php' : '' );
		if ( ! $there && $zip && file_exists( $zip ) ) {
			// The folder is gone even though the upgrader may have said "success": put the old version back.
			if ( WP_Filesystem() ) { unzip_file( $zip, WP_PLUGIN_DIR ); }
			wp_clean_plugins_cache( true );
			if ( file_exists( WP_PLUGIN_DIR . '/' . $slug ) ) { activate_plugin( $slug ); $there = $slug; }
			$res = new WP_Error( 'update_failed', 'The update removed the plugin folder; the previous version was restored.', [ 'status' => 500, 'restored' => (bool) $there ] );
		} elseif ( $there && ! is_plugin_active( $there ) ) {
			activate_plugin( $there );
		}
		if ( ! is_wp_error( $res ) && $zip ) { @unlink( $zip ); } // phpcs:ignore -- keep the backup only when something went wrong
		delete_transient( 'cb_self_update_lock' );
		return $res;
	}

	private static function self_update_run( array $release ) {
		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		require_once ABSPATH . 'wp-admin/includes/misc.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		delete_site_transient( 'update_plugins' );
		wp_update_plugins();
		// If WordPress couldn't finish its own check (wordpress.org unreachable from this host),
		// the update list has no entry for us and the upgrader says "latest". Add it ourselves.
		$slug = plugin_basename( CB_FILE );
		$t    = get_site_transient( 'update_plugins' );
		if ( ! is_object( $t ) ) { $t = new stdClass(); }
		if ( empty( $t->response[ $slug ] ) || version_compare( $t->response[ $slug ]->new_version ?? '0', $release['version'], '<' ) ) {
			$t->last_checked      = time();
			$t->checked           = is_array( $t->checked ?? null ) ? $t->checked : [];
			$t->checked[ $slug ]  = CB_VERSION;
			$t->response          = is_array( $t->response ?? null ) ? $t->response : [];
			$t->response[ $slug ] = (object) [ 'id' => $slug, 'slug' => dirname( $slug ), 'plugin' => $slug, 'new_version' => $release['version'], 'url' => self::HOMEPAGE, 'package' => $release['package'] ];
			set_site_transient( 'update_plugins', $t );
		}
		$upgrader = new Plugin_Upgrader( new Automatic_Upgrader_Skin() );
		$res      = $upgrader->upgrade( $slug );
		$method   = 'update';
		if ( is_wp_error( $res ) || ! $res ) {
			// Something on this site keeps us out of WordPress's update list (a security or
			// update-manager plugin, a filter…), so the normal update says "latest". Install the
			// new package straight from our update server instead — same files, same folder.
			$log      = $upgrader->skin->get_upgrade_messages();
			$upgrader = new Plugin_Upgrader( new Automatic_Upgrader_Skin() );
			$upgrader->init();
			$upgrader->upgrade_strings();
			$res = $upgrader->run( [
				'package'           => $release['package'],
				'destination'       => WP_PLUGIN_DIR,
				'clear_destination' => true,
				'clear_working'     => true,
				'hook_extra'        => [ 'plugin' => $slug, 'type' => 'plugin', 'action' => 'update' ],
			] );
			$method = 'direct';
			if ( is_wp_error( $res ) || ! $res ) {
				return new WP_Error( 'update_failed', is_wp_error( $res ) ? $res->get_error_message() : 'Upgrade failed.', [ 'status' => 500, 'log' => array_merge( (array) $log, (array) $upgrader->skin->get_upgrade_messages() ) ] );
			}
			if ( ! is_plugin_active( $slug ) ) { activate_plugin( $slug ); }
		}
		wp_clean_plugins_cache( true );
		return [ 'ok' => true, 'updated' => true, 'from' => CB_VERSION, 'to' => $release['version'], 'method' => $method ];
	}

	/** Daily: install a newer Claude Bridge if there is one. Never throws. */
	public static function cron_self_update() {
		try {
			$release = self::release( true );
			if ( $release && version_compare( $release['version'], CB_VERSION, '>' ) ) { self::self_update(); }
		} catch ( \Throwable $e ) { /* try again tomorrow */ }
	}

	/* ─── admin ─── */

	public static function admin_settings() {
		register_setting( 'claude_bridge_group', self::OPT_MODE );
	}

	public static function admin_menu() {
		add_management_page( 'Claude Bridge', 'Claude Bridge', 'manage_options', 'claude-bridge', [ __CLASS__, 'admin_page' ] );
	}

	public static function admin_page() {
		if ( isset( $_POST['cb_update_now'] ) && check_admin_referer( 'cb_update_now' ) && current_user_can( 'update_plugins' ) ) {
			$res = self::self_update();
			if ( is_wp_error( $res ) ) {
				echo '<div class="notice notice-error"><p>Update failed: ' . esc_html( $res->get_error_message() ) . '</p></div>';
			} elseif ( ! empty( $res['updated'] ) ) {
				echo '<div class="notice notice-success"><p>Updated to v' . esc_html( $res['to'] ) . '. <a href="">Reload this page</a> to see it.</p></div>';
			} else {
				echo '<div class="notice notice-info"><p>Already on the latest version.</p></div>';
			}
		}
		if ( isset( $_POST['cb_tracking_set'] ) && check_admin_referer( 'cb_tracking_set' ) && current_user_can( 'manage_options' ) ) {
			update_option( 'cb_tracking', '1' === $_POST['cb_tracking_set'] ? '1' : '0', false );
			if ( class_exists( 'CB_Visits' ) ) { CB_Visits::maybe_install(); }
			echo '<div class="notice notice-success"><p>Visit tracking ' . ( '1' === $_POST['cb_tracking_set'] ? 'switched on' : 'switched off' ) . '. Clear the page cache so visitors get the tracker.</p></div>';
		}
		if ( isset( $_POST['cb_regen'] ) && check_admin_referer( 'cb_regen' ) ) {
			update_option( self::OPT_TOKEN, wp_generate_password( 40, false, false ), false );
			echo '<div class="notice notice-success"><p>Token regenerated.</p></div>';
		}
		settings_errors( 'claude_bridge_group' );
		$base    = rest_url( CB_NS );
		$token   = self::token();
		$mode    = get_option( self::OPT_MODE, 'token_only' );
		$release = self::release();
		$latest  = $release['version'] ?? null;
		$has_upd = $latest && version_compare( $latest, CB_VERSION, '>' );
		?>
		<div class="wrap">
		<h1>
			Claude Bridge
			<span style="font-size:13px;color:#666;font-weight:400"> v<?php echo CB_VERSION; ?></span>
			<?php if ( $has_upd ) : ?>
				<span style="font-size:13px;color:#d63638;font-weight:400"> — Update available: v<?php echo esc_html( $latest ); ?></span>
			<?php endif; ?>
		</h1>
		<?php if ( $has_upd && current_user_can( 'update_plugins' ) ) : ?>
			<form method="post" style="margin:8px 0 14px"><?php wp_nonce_field( 'cb_update_now' ); ?>
				<button class="button button-primary" name="cb_update_now" value="1">Update now to v<?php echo esc_html( $latest ); ?></button>
				<span style="color:#666;margin-left:8px">It also installs itself within a day.</span>
			</form>
		<?php endif; ?>

		<table class="form-table" style="max-width:820px">
		<table class="form-table" style="max-width:820px">
		<tr><th style="width:160px">Visit tracking</th><td>
			<?php $cb_trk = '1' === get_option( 'cb_tracking', '0' ); ?>
			<form method="post" style="display:inline"><?php wp_nonce_field( 'cb_tracking_set' ); ?>
				<strong><?php echo $cb_trk ? 'On' : 'Off'; ?></strong>
				<button class="button" name="cb_tracking_set" value="<?php echo $cb_trk ? '0' : '1'; ?>" style="margin-left:8px"><?php echo $cb_trk ? 'Switch off' : 'Switch on'; ?></button>
			</form>
			<p class="description">Page views and form steps for the dashboard. No names, emails, phones, IPs or cookies.</p>
		</td></tr>
		<tr><th style="width:160px">Cache</th><td>
			<a class="button button-primary" href="<?php echo esc_url( self::purge_url() ); ?>">⟳ Purge cache now</a>
			<span style="color:#666;margin-left:10px">Clears every cache on this site, then checks whether the page is served fresh.</span>
			<p class="description" style="margin-top:8px">
				<?php $d = self::detected_purgers(); ?>
				Found here: <?php echo $d ? '<code>' . implode( '</code>, <code>', array_map( 'esc_html', $d ) ) . '</code>' : 'no cache plugins — purging falls back to re-saving a page, which is what clears host caches like SiteGround Dynamic Cache'; ?>.<br>
				There is also a <strong>⟳ Purge cache</strong> button in the toolbar at the top of every admin page.
			</p>
		</td></tr>
		<tr><th style="width:160px">API base</th><td><code><?php echo esc_html( $base ); ?></code></td></tr>
		<tr><th>Token</th><td>
			<input type="text" readonly onclick="this.select()" style="width:100%;max-width:560px;font-family:monospace;padding:8px" value="<?php echo esc_attr( $token ); ?>"><br>
			<form method="post" style="margin-top:8px"><?php wp_nonce_field( 'cb_regen' ); ?>
				<button class="button" name="cb_regen" value="1">Regenerate token</button>
				<span style="color:#666;margin-left:10px">Regenerating immediately revokes the old token.</span>
			</form>
		</td></tr>
		</table>

		<form method="post" action="options.php" style="max-width:820px">
		<?php settings_fields( 'claude_bridge_group' ); ?>
		<table class="form-table">
		<tr>
			<th style="width:160px">Auth mode</th>
			<td>
				<label><input type="radio" name="<?php echo esc_attr( self::OPT_MODE ); ?>" value="token_only" <?php checked( $mode, 'token_only' ); ?>> <strong>Token only</strong></label>
				<p class="description" style="margin-left:22px">Just the X-Claude-Token header. Use when Application Passwords are disabled or blocked (GoDaddy, Sucuri WAF, etc.).</p>
				<br>
				<label><input type="radio" name="<?php echo esc_attr( self::OPT_MODE ); ?>" value="token_and_apppass" <?php checked( $mode, 'token_and_apppass' ); ?>> <strong>Token + Application Password</strong></label>
				<p class="description" style="margin-left:22px">More secure. Requires admin Application Password via HTTP Basic Auth, plus the token.</p>
			</td>
		</tr>
		</table>
		<?php submit_button( 'Save Settings' ); ?>
		</form>

		<hr style="max-width:820px">
		<h2 style="font-size:15px;margin-top:18px">Endpoints</h2>
		<table class="widefat" style="max-width:820px">
		<thead><tr><th>Method + URL</th><th>Body / Params</th><th>Action</th></tr></thead>
		<tbody>
		<tr><td><code>GET  /ping</code></td><td>—</td><td>Health check + version</td></tr>
		<tr><td><code>GET  /pages</code></td><td>—</td><td>List all pages (id, title, slug, status, link)</td></tr>
		<tr><td><code>GET  /page/{id}</code></td><td>—</td><td>Get full page content</td></tr>
		<tr><td><code>POST /page/create</code></td><td>title, slug?, content|content_b64, status?, parent?</td><td>Create a page (draft by default)</td></tr>
		<tr><td><code>POST /page/update</code></td><td>id, content|content_b64?, title?, status?, slug?, parent?</td><td>Update existing page</td></tr>
		<tr><td><code>POST /page/upsert</code></td><td>title, slug, content|content_b64, status?</td><td>Create if slug missing, update if exists</td></tr>
		<tr><td><code>GET  /posts</code></td><td>?type=&amp;search=&amp;limit=</td><td>List posts / pages / elementor templates</td></tr>
		<tr><td><code>POST /replace</code></td><td>ids:[…], pairs:{old:new}, dry_run?</td><td>Scoped find/replace (content + meta)</td></tr>
		<tr><td><code>POST /meta</code></td><td>id, key, value? (omit to read)</td><td>Read or write any post meta key</td></tr>
		<tr><td><code>GET  /media</code></td><td>?search=&amp;limit=</td><td>List media library items</td></tr>
		<tr><td><code>POST /media/sideload</code></td><td>url, filename?, title?, alt?</td><td>Import an image from a URL (deduped by source URL)</td></tr>
		<tr><td><code>POST /media/upload</code></td><td>filename, content_b64, title?, alt?</td><td>Upload a file as base64 (WAF-safe)</td></tr>
		<tr><td><code>GET  /redirects</code></td><td>—</td><td>List managed redirects</td></tr>
		<tr><td><code>POST /redirects</code></td><td>add:[{from,to,code?}], remove:[from]</td><td>Add/remove 301 redirects</td></tr>
		<tr><td><code>POST /site/404</code></td><td>id</td><td>Use an Elementor page as the site's 404 page</td></tr>
		<tr><td><code>GET  /elementor/templates</code></td><td>—</td><td>List Theme Builder templates (type, conditions, status)</td></tr>
		<tr><td><code>POST /elementor/template/upsert</code></td><td>id?, title, type, status?, data_b64, page_settings?, conditions?</td><td>Create or update a Theme Builder template</td></tr>
		<tr><td><code>POST /elementor/template/status</code></td><td>id, status</td><td>Publish or unpublish a template</td></tr>
		<tr><td><code>POST /elementor/conditions</code></td><td>id, conditions:[…]</td><td>Set where a template displays</td></tr>
		<tr><td><code>GET  /plugin-settings</code></td><td>option, keys? (comma list)</td><td>Read allowlisted plugin settings (cfg_*)</td></tr>
		<tr><td><code>POST /plugin-settings</code></td><td>option, set:{…}, note?</td><td>Merge-update plugin settings; backs up first and rolls back if other keys change</td></tr>
		<tr><td><code>POST /plugin-settings/restore</code></td><td>option, note?</td><td>Put back the previous settings (last 5 kept)</td></tr>
		<tr><td><code>POST /option</code></td><td>key, value? (omit to read)</td><td>Read/write allowlisted site options (front page, WooCommerce pages)</td></tr>
		<tr><td><code>GET  /wc/products</code></td><td>?search=&amp;limit=</td><td>Read product data (read-only — never writes prices)</td></tr>
		<tr><td><code>GET  /cftg/entries</code></td><td>since?, status?, form?, limit?, offset?</td><td>Read CFT Group Forms entries (read-only)</td></tr>
		<tr><td><code>POST /purge</code></td><td>ids?, urls?, all?, verify?</td><td>Clear every cache this site has, then report what the server returns</td></tr>
		<tr><td><code>POST /cache/flush</code></td><td>—</td><td>Flush RankMath sitemap, SiteGround, Elementor CSS caches</td></tr>
		<tr><td><code>GET  /plugins</code></td><td>refresh?</td><td>Your plugins on this site (Contact Form + GHL, CFT Group Forms, AutoShippers Forms) and any update offered</td></tr>
		<tr><td><code>POST /plugins/update</code></td><td>plugins? (basenames)</td><td>Update your plugins to the version their own updater offers — never a URL or package</td></tr>
		<tr><td><code>POST /self-update</code></td><td>—</td><td>Install the latest plugin version immediately</td></tr>
		</tbody>
		</table>

		<p style="color:#666;max-width:820px;margin-top:14px">
			<strong>Cache:</strong> writes purge the pages they touch automatically — send <code>"purge": false</code> to skip.
			Purgers detected on this site: <?php $d = self::detected_purgers(); echo $d ? '<code>' . implode( '</code>, <code>', array_map( 'esc_html', $d ) ) . '</code>' : 'none — <code>/purge</code> falls back to re-saving the post, which is what clears host-level caches like SiteGround Dynamic Cache'; ?>.<br>
			<strong>Auth:</strong> pass token as <code>X-Claude-Token: {token}</code> header, or append <code>?token={token}</code> to the URL.<br>
			<strong>WAF bypass:</strong> if GoDaddy/Sucuri blocks HTML in POST bodies, base64-encode the HTML and send it as <code>content_b64</code> instead of <code>content</code>. The plugin decodes it server-side.<br>
			<strong>Activity log:</strong> send <code>note</code> with any write to describe the change — it appears on the private activity dashboard with the page link.<br>
			<strong>Updates:</strong> installed automatically from the private update server — nothing to configure.
		</p>
		<hr style="max-width:820px">
		<p style="color:#888">Deactivate this plugin at any time to immediately close all API access. &nbsp;·&nbsp; By <a href="<?php echo esc_url( self::HOMEPAGE ); ?>" target="_blank">Adel Emad</a></p>
		</div>
		<?php
	}
}

Claude_Bridge::init();
require_once __DIR__ . '/includes-visit-tracker.php';
require_once __DIR__ . '/includes-page-repair.php';

/* Public helpers for other plugins (form analytics): read and write the shared change history.
   Plugins should check function_exists() so they still work on a site without Claude Bridge. */
if ( ! function_exists( 'cb_get_changes' ) ) {
	function cb_get_changes( array $args = [] ) { return Claude_Bridge::change_list( $args ); }
}
if ( ! function_exists( 'cb_log_change' ) ) {
	/** @return array|WP_Error the stored entry */
	function cb_log_change( array $entry ) { $r = Claude_Bridge::change_add( [ $entry ] ); return is_wp_error( $r ) ? $r : $r[0]; }
}
if ( ! function_exists( 'cb_delete_change' ) ) {
	function cb_delete_change( $id ) { $r = new WP_REST_Request( 'POST' ); $r->set_param( 'id', (string) $id ); return Claude_Bridge::changes_delete( $r ); }
}
