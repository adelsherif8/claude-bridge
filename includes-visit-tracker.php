<?php
/**
 * Claude Bridge — visit tracker (shared by every form plugin on the site).
 *
 * One table, {prefix}cb_events, with one row per event: page views from every page, plus the form
 * events each plugin sends (form_view, form_start, step, answer, error, spam, submit). Every event
 * carries the visit's id, landing page, traffic source (referrer, UTMs, click ids) and device, so a
 * visit that leaves halfway still says where it came from. No IP address, user agent, cookie, name,
 * email or phone is ever stored. Off until switched on per site (POST /tracking {"on":true}).
 *
 *   Browser:  window.cbTrack(event, {form, ver, step, step_n, answer, error, spam})   window.cbSid()
 *   PHP:      cb_track_event([...])   — e.g. after a submission, with entry_id and ghl_id
 *   Reports:  GET /sessions (one row per visit that saw a form)   GET /pageviews (views, bounce rate)
 */
defined( 'ABSPATH' ) || exit;

class CB_Visits {
	const DB_VER   = '1';
	const EVENTS   = [ 'pageview', 'form_view', 'form_start', 'step', 'answer', 'error', 'spam', 'submit' ];
	const SRC_KEYS = [ 'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content', 'gclid', 'fbclid', 'msclkid' ];
	const DAY_CAP  = 60000;   // events stored per day, per site
	const SID_CAP  = 400;     // events per visit
	const KEEP_DAYS = 548;    // ~18 months

	public static function table() { global $wpdb; return $wpdb->prefix . 'cb_events'; }
	public static function on() { return '1' === get_option( 'cb_tracking', '0' ); }

	public static function init() {
		add_action( 'init', [ __CLASS__, 'maybe_install' ] );
		add_action( 'wp_head', [ __CLASS__, 'script' ], 0 );
		add_action( 'cb_visits_prune', [ __CLASS__, 'prune' ] );
		add_action( 'init', static function () { if ( ! wp_next_scheduled( 'cb_visits_prune' ) ) { wp_schedule_event( time() + 3600, 'daily', 'cb_visits_prune' ); } } );
	}

	public static function maybe_install() {
		if ( get_option( 'cb_events_db' ) === self::DB_VER ) { return; }
		global $wpdb;
		$t = self::table(); $c = $wpdb->get_charset_collate();
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta( "CREATE TABLE {$t} (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			ts DATETIME NOT NULL,
			sid VARCHAR(40) NOT NULL DEFAULT '',
			ev VARCHAR(20) NOT NULL DEFAULT '',
			form VARCHAR(60) NOT NULL DEFAULT '',
			ver VARCHAR(60) NOT NULL DEFAULT '',
			step VARCHAR(80) NOT NULL DEFAULT '',
			step_n SMALLINT NOT NULL DEFAULT 0,
			answer VARCHAR(255) NOT NULL DEFAULT '',
			page VARCHAR(500) NOT NULL DEFAULT '',
			landing VARCHAR(500) NOT NULL DEFAULT '',
			ref VARCHAR(500) NOT NULL DEFAULT '',
			utm_source VARCHAR(200) NOT NULL DEFAULT '',
			utm_medium VARCHAR(200) NOT NULL DEFAULT '',
			utm_campaign VARCHAR(200) NOT NULL DEFAULT '',
			utm_term VARCHAR(200) NOT NULL DEFAULT '',
			utm_content VARCHAR(200) NOT NULL DEFAULT '',
			gclid VARCHAR(200) NOT NULL DEFAULT '',
			fbclid VARCHAR(200) NOT NULL DEFAULT '',
			msclkid VARCHAR(200) NOT NULL DEFAULT '',
			device VARCHAR(10) NOT NULL DEFAULT '',
			entry_id VARCHAR(60) NOT NULL DEFAULT '',
			ghl_id VARCHAR(80) NOT NULL DEFAULT '',
			error VARCHAR(255) NOT NULL DEFAULT '',
			spam VARCHAR(160) NOT NULL DEFAULT '',
			PRIMARY KEY  (id),
			KEY idx_ts (ts),
			KEY idx_sid (sid),
			KEY idx_form_ts (form,ts)
		) {$c};" );
		update_option( 'cb_events_db', self::DB_VER, false );
	}

	public static function prune() {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM ' . self::table() . ' WHERE ts < %s LIMIT 50000', gmdate( 'Y-m-d H:i:s', time() - self::KEEP_DAYS * DAY_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB
	}

	/** Strip anything that looks like personal data from free text. */
	public static function scrub( $v, $n ) {
		$v = trim( preg_replace( '/[\x00-\x1F\x7F]+/u', ' ', wp_strip_all_tags( (string) $v ) ) );
		$v = preg_replace( '/[\w.+-]+@[\w-]+\.[\w.-]+/u', '[email]', $v );
		$v = preg_replace( '/\+?\d[\d\s().-]{7,}\d/u', '[number]', $v );
		return mb_substr( (string) $v, 0, $n );
	}
	/** URLs keep their path and only marketing parameters (no form fields that ended up in a query string). */
	public static function clean_url( $u ) {
		$u = (string) $u; if ( '' === $u ) { return ''; }
		$p = wp_parse_url( $u ); if ( ! $p || empty( $p['host'] ) ) { return ''; }
		$q = []; if ( ! empty( $p['query'] ) ) { parse_str( $p['query'], $all ); foreach ( $all as $k => $v ) { if ( is_string( $v ) && preg_match( '/^(utm_[a-z]+|gclid|gbraid|wbraid|fbclid|msclkid|[a-z]+_custom|ref|src|campaign|lang)$/i', $k ) ) { $q[ $k ] = mb_substr( $v, 0, 200 ); } } }
		return mb_substr( ( $p['scheme'] ?? 'https' ) . '://' . $p['host'] . ( $p['path'] ?? '/' ) . ( $q ? '?' . http_build_query( $q ) : '' ), 0, 500 );
	}

	/** Store one event (array). Returns true when saved. */
	public static function store( array $e ) {
		global $wpdb;
		$ev  = in_array( $e['ev'] ?? '', self::EVENTS, true ) ? $e['ev'] : null;
		$sid = preg_match( '/^[a-z0-9]{8,40}$/i', (string) ( $e['sid'] ?? '' ) ) ? strtolower( $e['sid'] ) : null;
		if ( ! $ev || ! $sid ) { return false; }
		$day = 'cb_ev_' . gmdate( 'Ymd' ); $n = (int) get_transient( $day );
		if ( $n >= self::DAY_CAP ) { return false; }
		set_transient( $day, $n + 1, 2 * DAY_IN_SECONDS );
		$s = static function ( $k, $len ) use ( $e ) { return self::scrub( $e[ $k ] ?? '', $len ); };
		$row = [
			'ts' => gmdate( 'Y-m-d H:i:s' ), 'sid' => $sid, 'ev' => $ev,
			'form' => sanitize_key( $e['form'] ?? '' ), 'ver' => $s( 'ver', 60 ), 'step' => $s( 'step', 80 ),
			'step_n' => max( 0, min( 999, (int) ( $e['step_n'] ?? 0 ) ) ), 'answer' => $s( 'answer', 255 ),
			'page' => self::clean_url( $e['page'] ?? '' ), 'landing' => self::clean_url( $e['landing'] ?? '' ),
			'ref' => '(direct)' === ( $e['ref'] ?? '' ) ? '(direct)' : self::clean_url( $e['ref'] ?? '' ),
			'device' => in_array( $e['device'] ?? '', [ 'mobile', 'tablet', 'desktop' ], true ) ? $e['device'] : '',
			'entry_id' => $s( 'entry_id', 60 ), 'ghl_id' => preg_replace( '/[^A-Za-z0-9_-]/', '', mb_substr( (string) ( $e['ghl_id'] ?? '' ), 0, 80 ) ),
			'error' => $s( 'error', 255 ), 'spam' => $s( 'spam', 160 ),
		];
		foreach ( self::SRC_KEYS as $k ) { $row[ $k ] = $s( $k, 200 ); }
		return (bool) $wpdb->insert( self::table(), $row );
	}

	/** POST /t — public, from the site's own pages only. Body: one event or {events:[…]} (max 20). */
	public static function ingest( WP_REST_Request $r ) {
		if ( ! self::on() ) { return new WP_REST_Response( [ 'ok' => false ], 204 ); }
		$home  = preg_replace( '/^www\./', '', (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		$from  = (string) ( $r->get_header( 'origin' ) ?: $r->get_header( 'referer' ) );
		$fhost = preg_replace( '/^www\./', '', (string) wp_parse_url( $from, PHP_URL_HOST ) );
		if ( $fhost !== $home ) { return new WP_Error( 'forbidden', 'Only from this site', [ 'status' => 403 ] ); }
		$body = json_decode( (string) $r->get_body(), true );
		if ( ! is_array( $body ) ) { return new WP_Error( 'bad', 'JSON body required', [ 'status' => 400 ] ); }
		$events = isset( $body['events'] ) && is_array( $body['events'] ) ? array_slice( $body['events'], 0, 20 ) : [ $body ];
		$saved = 0;
		foreach ( $events as $e ) {
			if ( ! is_array( $e ) ) { continue; }
			global $wpdb;
			$sid = (string) ( $e['sid'] ?? '' );
			if ( $sid && (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . self::table() . ' WHERE sid = %s', strtolower( $sid ) ) ) >= self::SID_CAP ) { continue; } // phpcs:ignore WordPress.DB
			$saved += self::store( $e ) ? 1 : 0;
		}
		return [ 'ok' => true, 'saved' => $saved ];
	}

	/** The browser side: visit id, landing page, traffic source, device; page view on load; cbTrack() for forms. */
	public static function script() {
		if ( ! self::on() || is_admin() || ( is_user_logged_in() && current_user_can( 'edit_posts' ) ) ) { return; }
		$url = esc_url_raw( rest_url( 'claude/v1/t' ) );
		echo "<script>(function(){var U=" . wp_json_encode( $url ) . ",S=sessionStorage,o;
try{var sid=S.getItem('cb_sid');if(!sid){sid=(Math.random().toString(36).slice(2)+Date.now().toString(36)).slice(0,24);S.setItem('cb_sid',sid);}
var land=S.getItem('cb_landing');if(!land){land=location.href.split('#')[0];S.setItem('cb_landing',land);}
var src={};try{src=JSON.parse(S.getItem('lead_src')||'null')||null;}catch(e){src=null;}
if(!src){var r=document.referrer||'',x=false;try{x=!!r&&new URL(r).hostname.replace(/^www\\./,'')!==location.hostname.replace(/^www\\./,'');}catch(e){}
src={referrer:x?r.slice(0,500):'(direct)'};var q=new URLSearchParams(location.search),A={utm_source:['utm_source','utmsource_custom'],utm_medium:['utm_medium','utmmedium_custom'],utm_campaign:['utm_campaign','utmcampaign_custom'],utm_term:['utm_term','utmterm_custom'],utm_content:['utm_content','utmcontent_custom'],gclid:['gclid','gclid_custom'],gbraid:['gbraid'],wbraid:['wbraid'],fbclid:['fbclid'],msclkid:['msclkid']};
for(var k in A){for(var i=0;i<A[k].length;i++){var v=String(q.get(A[k][i])||'').trim();if(v){src[k]=v.slice(0,500);break;}}}S.setItem('lead_src',JSON.stringify(src));}
var dev=matchMedia('(max-width:767px)').matches?'mobile':(matchMedia('(max-width:1024px)').matches?'tablet':'desktop');
function send(ev,d){try{d=d||{};var e={sid:sid,ev:ev,page:location.href.split('#')[0],landing:land,ref:src.referrer||'',device:dev,
utm_source:src.utm_source||'',utm_medium:src.utm_medium||'',utm_campaign:src.utm_campaign||'',utm_term:src.utm_term||'',utm_content:src.utm_content||'',gclid:src.gclid||src.gbraid||src.wbraid||'',fbclid:src.fbclid||'',msclkid:src.msclkid||''};
for(var k2 in d){if(d[k2]!=null)e[k2]=String(d[k2]).slice(0,255);}var b=JSON.stringify(e);
if(navigator.sendBeacon&&navigator.sendBeacon(U,new Blob([b],{type:'application/json'})))return;fetch(U,{method:'POST',body:b,headers:{'Content-Type':'application/json'},keepalive:true,credentials:'same-origin'}).catch(function(){});}catch(x2){}}
window.cbTrack=send;window.cbSid=function(){return sid;};send('pageview');}catch(e){window.cbTrack=function(){};window.cbSid=function(){return '';};}})();</script>\n";
	}

	/* ── reports (token-protected) ── */
	private static function range( WP_REST_Request $r ) {
		$tz   = new DateTimeZone( 'America/Toronto' );
		$from = preg_match( '/^\d{4}-\d{2}-\d{2}$/', (string) $r->get_param( 'from' ) ) ? $r->get_param( 'from' ) : wp_date( 'Y-m-d', time() - 6 * DAY_IN_SECONDS, $tz );
		$to   = preg_match( '/^\d{4}-\d{2}-\d{2}$/', (string) $r->get_param( 'to' ) ) ? $r->get_param( 'to' ) : wp_date( 'Y-m-d', null, $tz );
		$a = new DateTime( $from . ' 00:00:00', $tz ); $b = new DateTime( $to . ' 23:59:59', $tz );
		$a->setTimezone( new DateTimeZone( 'UTC' ) ); $b->setTimezone( new DateTimeZone( 'UTC' ) );
		return [ $from, $to, $a->format( 'Y-m-d H:i:s' ), $b->format( 'Y-m-d H:i:s' ), $tz ];
	}
	private static function eastern( $utc, $tz ) { $d = new DateTime( $utc, new DateTimeZone( 'UTC' ) ); $d->setTimezone( $tz ); return $d->format( 'Y-m-d H:i' ); }

	/** GET /sessions?from&to&form&limit&offset — one row per visit that saw a form (Eastern time). */
	public static function sessions( WP_REST_Request $r ) {
		global $wpdb; $t = self::table();
		if ( get_option( 'cb_events_db' ) !== self::DB_VER ) { return [ 'ok' => true, 'tracking' => self::on(), 'total' => 0, 'rows' => [] ]; }
		[ $from, $to, $a, $b, $tz ] = self::range( $r );
		$form  = sanitize_key( (string) $r->get_param( 'form' ) );
		$limit = max( 1, min( 1000, (int) ( $r->get_param( 'limit' ) ?: 200 ) ) ); $off = max( 0, (int) $r->get_param( 'offset' ) );
		$where = $wpdb->prepare( "ev <> 'pageview' AND form <> '' AND ts BETWEEN %s AND %s", $a, $b ) . ( $form ? $wpdb->prepare( ' AND form = %s', $form ) : '' );
		$total = (int) $wpdb->get_var( "SELECT COUNT(DISTINCT sid, form) FROM {$t} WHERE {$where}" ); // phpcs:ignore WordPress.DB
		$keys  = $wpdb->get_results( "SELECT sid, form, MIN(ts) AS first FROM {$t} WHERE {$where} GROUP BY sid, form ORDER BY first DESC LIMIT {$off}, {$limit}", ARRAY_A ); // phpcs:ignore WordPress.DB
		$rows = [];
		foreach ( (array) $keys as $k ) {
			$ev = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$t} WHERE sid = %s ORDER BY id ASC", $k['sid'] ), ARRAY_A ); // phpcs:ignore WordPress.DB
			$f = array_values( array_filter( $ev, static function ( $e ) use ( $k ) { return $e['form'] === $k['form']; } ) );
			$first = $ev[0]; $fv = null; $steps = []; $answers = []; $errors = []; $spam = ''; $vers = []; $entry = ''; $ghl = ''; $done = false; $maxn = -1; $last = '';
			foreach ( $f as $e ) {
				if ( ! $fv && in_array( $e['ev'], [ 'form_view', 'form_start', 'step' ], true ) ) { $fv = $e; }
				if ( $e['ver'] ) { $vers[ $e['ver'] ] = 1; }
				if ( in_array( $e['ev'], [ 'form_start', 'step', 'answer' ], true ) && $e['step'] !== '' ) { $steps[ $e['step'] ] = (int) $e['step_n']; if ( (int) $e['step_n'] >= $maxn ) { $maxn = (int) $e['step_n']; $last = $e['step']; } }
				if ( 'answer' === $e['ev'] && $e['step'] !== '' ) { $answers[ $e['step'] ] = $e['answer']; }
				if ( 'error' === $e['ev'] ) { $errors[] = $e['error'] ?: $e['answer']; }
				if ( 'spam' === $e['ev'] ) { $spam = $e['spam'] ?: 'flagged'; }
				if ( 'submit' === $e['ev'] ) { $done = true; $entry = $e['entry_id'] ?: $entry; $ghl = $e['ghl_id'] ?: $ghl; if ( $e['error'] ) { $errors[] = $e['error']; } }
			}
			asort( $steps );
			$pv = count( array_filter( $ev, static function ( $e ) { return 'pageview' === $e['ev']; } ) );
			$rows[] = [
				'visit_id' => $k['sid'], 'time_eastern' => self::eastern( $k['first'], $tz ), 'site' => home_url(), 'form' => $k['form'],
				'form_version' => implode( ', ', array_keys( $vers ) ), 'landing_page' => $first['landing'], 'form_page' => $fv ? $fv['page'] : '',
				'referrer' => $first['ref'], 'utm_source' => $first['utm_source'], 'utm_medium' => $first['utm_medium'], 'utm_campaign' => $first['utm_campaign'],
				'utm_term' => $first['utm_term'], 'utm_content' => $first['utm_content'], 'gclid' => $first['gclid'], 'fbclid' => $first['fbclid'], 'msclkid' => $first['msclkid'],
				'device' => $first['device'], 'pages_viewed' => $pv, 'steps_reached' => array_keys( $steps ), 'last_step' => $last, 'finished' => $done,
				'answers' => (object) $answers, 'errors' => array_values( array_unique( array_filter( $errors ) ) ), 'spam' => $spam, 'submission_id' => $entry, 'ghl_contact_id' => $ghl,
			];
		}
		return [ 'ok' => true, 'tracking' => self::on(), 'from' => $from, 'to' => $to, 'timezone' => 'America/Toronto (Eastern)', 'total' => $total, 'offset' => $off, 'rows' => $rows ];
	}

	/** GET /pageviews?from&to — per page: views, visits, entrances, bounces, bounce rate (Eastern dates). */
	public static function pageviews( WP_REST_Request $r ) {
		global $wpdb; $t = self::table();
		if ( get_option( 'cb_events_db' ) !== self::DB_VER ) { return [ 'ok' => true, 'tracking' => self::on(), 'pages' => [] ]; }
		[ $from, $to, $a, $b ] = self::range( $r );
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT sid, ev, page, form FROM {$t} WHERE ts BETWEEN %s AND %s ORDER BY id ASC LIMIT 500000", $a, $b ), ARRAY_A ); // phpcs:ignore WordPress.DB
		$vis = []; foreach ( (array) $rows as $e ) { $vis[ $e['sid'] ][] = $e; }
		$p = [];
		$path = static function ( $u ) { $x = wp_parse_url( (string) $u, PHP_URL_PATH ); return '/' . trim( strtolower( (string) ( $x ?: '/' ) ), '/' ); };
		foreach ( $vis as $sid => $ev ) {
			$views = array_values( array_filter( $ev, static function ( $e ) { return 'pageview' === $e['ev']; } ) );
			if ( ! $views ) { continue; }
			$interacted = (bool) array_filter( $ev, static function ( $e ) { return in_array( $e['ev'], [ 'form_start', 'step', 'answer', 'submit' ], true ); } );
			$entry = $path( $views[0]['page'] ); $seen = [];
			foreach ( $views as $v ) { $k = $path( $v['page'] ); $p[ $k ] = $p[ $k ] ?? [ 'page' => $k, 'views' => 0, 'visits' => 0, 'entrances' => 0, 'bounces' => 0 ]; $p[ $k ]['views']++; if ( empty( $seen[ $k ] ) ) { $p[ $k ]['visits']++; $seen[ $k ] = 1; } }
			$p[ $entry ]['entrances']++;
			if ( 1 === count( $views ) && ! $interacted ) { $p[ $entry ]['bounces']++; }
		}
		foreach ( $p as &$x ) { $x['bounce_rate_pct'] = $x['entrances'] ? round( 100 * $x['bounces'] / $x['entrances'], 1 ) : null; } unset( $x );
		usort( $p, static function ( $x, $y ) { return $y['views'] <=> $x['views']; } );
		return [ 'ok' => true, 'tracking' => self::on(), 'from' => $from, 'to' => $to, 'visits' => count( $vis ), 'pages' => array_slice( array_values( $p ), 0, 300 ) ];
	}

	/** GET/POST /tracking {on: true|false} — switch the tracker on or off for this site. */
	public static function tracking( WP_REST_Request $r ) {
		if ( 'POST' === $r->get_method() ) { update_option( 'cb_tracking', $r->get_param( 'on' ) ? '1' : '0', false ); self::maybe_install(); }
		global $wpdb;
		$n = get_option( 'cb_events_db' ) === self::DB_VER ? (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . self::table() . ' WHERE ts > %s', gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS ) ) ) : 0; // phpcs:ignore WordPress.DB
		return [ 'ok' => true, 'on' => self::on(), 'events_last_24h' => $n ];
	}
}
CB_Visits::init();

if ( ! function_exists( 'cb_track_event' ) ) {
	/** For form plugins (server side): e.g. cb_track_event(['sid'=>$_POST['cb_sid'],'ev'=>'submit','form'=>'aligner','ver'=>'2.6.47','entry_id'=>123,'ghl_id'=>'abc']). */
	function cb_track_event( array $e ) { return CB_Visits::on() ? CB_Visits::store( $e ) : false; }
}
