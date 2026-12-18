<?php
/**
 * Page repair (opt-in per page) — a save always goes through, and any damage the editor did is undone.
 *
 * Elementor's Text Editor and kses strip <svg>/<script>/<style>, escape closing tags and unbalance <div>s
 * in hand-built page code. For pages switched on via POST /repair the last healthy layout is kept in
 * _cb_good_layout. When a save arrives damaged, the healthy code is used and the words, links and
 * images the person changed are carried over into it. Healthy saves are stored exactly as sent.
 *
 * Also: clean head (opt-in per site) — fixes wrong-host/http asset addresses and drops links to
 * stylesheets that no longer exist on disk.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class CB_Page_Repair {

	const OPT       = 'claude_bridge_repair_pages';   // [ page_id => 1 ]
	const OPT_CLEAN = 'claude_bridge_clean_head';     // 1 = on
	const GOOD      = '_cb_good_layout';
	private static $busy = false;

	public static function init() {
		// Before the older page guard (priority 10), so a guarded page sees the repaired layout.
		add_filter( 'update_post_metadata', [ __CLASS__, 'on_meta' ], 5, 4 );
		add_filter( 'add_post_metadata',    [ __CLASS__, 'on_meta' ], 5, 4 );
		add_filter( 'delete_post_metadata', [ __CLASS__, 'on_delete' ], 5, 3 );
		add_action( 'admin_notices',        [ __CLASS__, 'notice' ] );
		add_action( 'template_redirect',    [ __CLASS__, 'clean_start' ], 1 );
		add_action( 'rest_api_init', static function () {
			$a = [ 'Claude_Bridge', 'auth' ];
			register_rest_route( CB_NS, '/repair', [ 'methods' => 'GET',  'permission_callback' => $a, 'callback' => [ __CLASS__, 'status' ] ] );
			register_rest_route( CB_NS, '/repair', [ 'methods' => 'POST', 'permission_callback' => $a, 'callback' => [ __CLASS__, 'save' ] ] );
		} );
	}

	public static function on( $id ) {
		$l = get_option( self::OPT, [] );
		return is_array( $l ) && isset( $l[ (int) $id ] );
	}

	/* ─── saving ─── */

	public static function on_meta( $check, $id, $key, $value ) {
		if ( null !== $check || self::$busy || ! in_array( $key, [ '_elementor_data', '_elementor_edit_mode' ], true ) || ! self::on( $id ) ) { return $check; }
		if ( '_elementor_edit_mode' === $key ) { return 'builder' === $value ? $check : true; }

		$json = is_string( $value ) ? $value : wp_json_encode( $value );
		$new  = json_decode( $json, true );
		$good = json_decode( (string) get_post_meta( $id, self::GOOD, true ), true );
		if ( ! is_array( $new ) || ! is_array( $good ) ) { return $check; }

		// Claude's own writes are deliberate: they become the new healthy copy.
		$by_claude = defined( 'REST_REQUEST' ) && REST_REQUEST && ! empty( $_SERVER['HTTP_X_CLAUDE_TOKEN'] );
		$fixes     = [];
		$out       = $by_claude ? $new : self::repair_layout( $good, $new, $fixes );
		$out_json  = $fixes ? wp_json_encode( $out ) : $json;
		if ( ! $out_json ) { return $check; }

		self::$busy = true;
		update_post_meta( $id, self::GOOD, wp_slash( $out_json ) );
		if ( $fixes ) {
			$done = update_post_meta( $id, '_elementor_data', wp_slash( $out_json ) );
			delete_post_meta( $id, '_elementor_css' );
			if ( get_current_user_id() ) {
				set_transient( 'cb_repair_notice_' . get_current_user_id(), 'Your changes to “' . get_the_title( $id ) . '” were saved. The editor had damaged the page code, so it was repaired automatically: ' . implode( '; ', array_unique( $fixes ) ) . '.', 600 );
			}
		}
		self::$busy = false;
		return $fixes ? ( false !== $done || true ) : $check;
	}

	public static function on_delete( $check, $id, $key ) {
		if ( null !== $check || self::$busy || ! in_array( $key, [ '_elementor_data', '_elementor_edit_mode' ], true ) || ! self::on( $id ) ) { return $check; }
		return true;
	}

	public static function notice() {
		$k = 'cb_repair_notice_' . get_current_user_id();
		$m = get_transient( $k );
		if ( ! $m ) { return; }
		delete_transient( $k );
		echo '<div class="notice notice-success is-dismissible"><p>' . esc_html( $m ) . '</p></div>';
	}

	/* ─── repairing ─── */

	/** All page-code widgets in a layout: id => html. */
	private static function widgets( $els, &$out = [] ) {
		foreach ( (array) $els as $e ) {
			if ( ! is_array( $e ) ) { continue; }
			if ( 'html' === ( $e['widgetType'] ?? '' ) ) { $out[ $e['id'] ?? '' ] = (string) ( $e['settings']['html'] ?? '' ); }
			self::widgets( $e['elements'] ?? [], $out );
		}
		return $out;
	}

	public static function repair_layout( array $good, array $new, array &$fixes ) {
		$was  = self::widgets( $good );
		$walk = static function ( $els ) use ( &$walk, $was, &$fixes ) {
			foreach ( $els as &$e ) {
				if ( ! is_array( $e ) ) { continue; }
				$type = $e['widgetType'] ?? '';
				if ( in_array( $type, [ 'html', 'text-editor' ], true ) ) {
					if ( ! is_array( $e['settings'] ?? null ) ) { $e['settings'] = []; }
					$field = 'html' === $type ? 'html' : 'editor';
					$code  = (string) ( $e['settings'][ $field ] ?? '' );
					$old   = $was[ $e['id'] ?? '' ] ?? null;
					if ( null === $old && 'text-editor' === $type ) { $old = self::closest( $was, $code ); }
					if ( null !== $old ) {
						if ( 'text-editor' === $type ) {
							$e['widgetType'] = 'html';
							unset( $e['settings']['editor'] );
							$fixes[] = 'the page code was moved back to an HTML widget';
						}
						if ( $code !== $old ) {
							$why = self::damage( $old, $code );
							if ( $why ) { $code = self::merge( $old, $code ); $fixes[] = $why; }
						}
						$e['settings']['html'] = $code;
					}
				}
				if ( ! empty( $e['elements'] ) && is_array( $e['elements'] ) ) { $e['elements'] = $walk( $e['elements'] ); }
			}
			unset( $e );
			return $els;
		};
		return $walk( $new );
	}

	/** The stored widget this pasted page code came from, if most of its words match. */
	private static function closest( array $was, $code ) {
		if ( ! preg_match( '#<(section|main)\b#i', $code ) ) { return null; }
		$best = null; $top = 0.5;
		$b = array_unique( self::words( $code ) );
		foreach ( $was as $html ) {
			$a = array_unique( self::words( $html ) );
			if ( ! $a || ! $b ) { continue; }
			$s = count( array_intersect( $a, $b ) ) / max( count( $a ), count( $b ) );
			if ( $s > $top ) { $top = $s; $best = $html; }
		}
		return $best;
	}

	private static function counts( $c ) {
		return [
			'svg'     => preg_match_all( '#<svg\b#i', $c ),
			'script'  => preg_match_all( '#<script\b#i', $c ),
			'style'   => preg_match_all( '#<style\b#i', $c ),
			'iframe'  => preg_match_all( '#<iframe\b#i', $c ),
			'escaped' => preg_match_all( '#&lt;/?\s*(a|div|span|button|section|p|li|svg|path|script|style)\b#i', $c ),
			'div'     => preg_match_all( '#<div\b#i', $c ) - preg_match_all( '#</div\s*>#i', $c ),
		];
	}

	/** What the editor broke, in plain words, or '' when the save is healthy. */
	public static function damage( $old, $new ) {
		$a = self::counts( $old );
		$b = self::counts( $new );
		$w = [];
		if ( $b['escaped'] > $a['escaped'] ) { $w[] = 'code that would have shown as text was fixed'; }
		if ( $b['div'] !== $a['div'] )       { $w[] = 'the layout structure was restored'; }
		// Fewer icons/scripts is only damage when the words around them are still there (otherwise a section was deleted on purpose).
		$ta = self::words( $old ); $tb = self::words( $new );
		$kept = count( $ta ) ? count( array_intersect( $ta, $tb ) ) / count( $ta ) : 1;
		foreach ( [ 'svg' => 'icons', 'script' => 'scripts', 'style' => 'styles', 'iframe' => 'embeds' ] as $k => $name ) {
			$gone = $a[ $k ] - $b[ $k ];
			if ( $gone > 0 && ( 0 === $b[ $k ] && $a[ $k ] > 2 || $gone / $a[ $k ] > ( 1 - $kept ) * 3 + 0.02 ) ) { $w[] = $gone . ' ' . $name . ' were put back'; }
		}
		return implode( '; ', $w );
	}

	/** Splits code into [ text/markup pieces ]; odd handling keeps script/style/svg/comments as markup. */
	private static function pieces( $html ) {
		$p = preg_split( '#(<!--.*?-->|<(script|style|svg)\b.*?</\2\s*>|<[a-z/!][^>]*>)#is', $html, -1, PREG_SPLIT_DELIM_CAPTURE );
		return is_array( $p ) ? $p : [ $html ];
	}

	private static function norm( $t ) {
		$t = preg_replace( '#&lt;/?\s*[a-z0-9]+\s*/?\s*&gt;#i', ' ', $t );
		$t = preg_replace( '#(^|\s|>)/[a-z][a-z0-9]{0,8}>#i', ' ', $t ); // "/div>" left behind by a half-eaten closing tag
		$t = html_entity_decode( $t, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		$t = strtr( $t, [ '’' => "'", '‘' => "'", '“' => '"', '”' => '"', "\xc2\xa0" => ' ' ] );
		return trim( preg_replace( '#\s+#u', ' ', $t ) );
	}

	/** Visible text runs of some code: [ [ piece index, normalised text ], … ] */
	private static function runs( array $p ) {
		$r = []; $n = count( $p );
		for ( $i = 0; $i < $n; $i++ ) {
			if ( '' === $p[ $i ] || '<' === $p[ $i ][0] || in_array( strtolower( $p[ $i ] ), [ 'script', 'style', 'svg' ], true ) ) { continue; }
			$t = self::norm( $p[ $i ] );
			if ( '' !== $t ) { $r[] = [ $i, $t ]; }
		}
		return $r;
	}

	private static function words( $html ) {
		return array_column( self::runs( self::pieces( $html ) ), 1 );
	}

	/** Longest common subsequence → list of [ oldStart, oldLen, newStart, newLen ] for the parts that differ. */
	private static function diff( array $a, array $b ) {
		$s = 0; $n = count( $a ); $m = count( $b );
		while ( $s < $n && $s < $m && $a[ $s ] === $b[ $s ] ) { $s++; }
		while ( $n > $s && $m > $s && $a[ $n - 1 ] === $b[ $m - 1 ] ) { $n--; $m--; }
		$A = array_slice( $a, $s, $n - $s ); $B = array_slice( $b, $s, $m - $s );
		$x = count( $A ); $y = count( $B );
		if ( ! $x && ! $y ) { return []; }
		if ( $x * $y > 4000000 ) { return null; }
		$L = array_fill( 0, $x + 1, array_fill( 0, $y + 1, 0 ) );
		for ( $i = $x - 1; $i >= 0; $i-- ) { for ( $j = $y - 1; $j >= 0; $j-- ) { $L[ $i ][ $j ] = $A[ $i ] === $B[ $j ] ? $L[ $i + 1 ][ $j + 1 ] + 1 : max( $L[ $i + 1 ][ $j ], $L[ $i ][ $j + 1 ] ); } }
		$out = []; $i = $j = 0; $oi = $oj = 0;
		while ( $i < $x && $j < $y ) {
			if ( $A[ $i ] === $B[ $j ] ) {
				if ( $i > $oi || $j > $oj ) { $out[] = [ $s + $oi, $i - $oi, $s + $oj, $j - $oj ]; }
				$i++; $j++; $oi = $i; $oj = $j;
			} elseif ( $L[ $i + 1 ][ $j ] >= $L[ $i ][ $j + 1 ] ) { $i++; } else { $j++; }
		}
		if ( $x > $oi || $y > $oj ) { $out[] = [ $s + $oi, $x - $oi, $s + $oj, $y - $oj ]; }
		return $out;
	}

	/** The healthy code $old with the words, links and image changes of $new. */
	public static function merge( $old, $new ) {
		$p = self::pieces( $old );
		$a = self::runs( $p );
		$b = self::words( $new );
		$d = self::diff( array_column( $a, 1 ), $b );
		if ( $d ) {
			foreach ( $d as $c ) {
				list( $ai, $al, $bi, $bl ) = $c;
				$put = array_slice( $b, $bi, $bl );
				if ( $al && self::norm( implode( ' ', array_column( array_slice( $a, $ai, $al ), 1 ) ) ) === self::norm( implode( ' ', $put ) ) ) { continue; } // same words, split differently
				if ( 0 === $al ) {
					// Added words: keep them next to the text they follow.
					$k = $ai > 0 ? $ai - 1 : 0;
					if ( ! isset( $a[ $k ] ) ) { continue; }
					$add = implode( '<br>', array_map( 'esc_html', $put ) );
					$p[ $a[ $k ][0] ] = $ai > 0 ? rtrim( $p[ $a[ $k ][0] ] ) . '<br>' . $add : $add . '<br>' . ltrim( $p[ $a[ $k ][0] ] );
					continue;
				}
				for ( $q = 0; $q < $al; $q++ ) {
					$t = $q === $al - 1 ? implode( ' ', array_slice( $put, $q ) ) : ( $put[ $q ] ?? '' );
					$i = $a[ $ai + $q ][0];
					preg_match( '#^\s*#u', $p[ $i ], $l ); preg_match( '#\s*$#u', $p[ $i ], $r );
					$p[ $i ] = $l[0] . esc_html( $t ) . $r[0];
				}
			}
		}
		// preg_split also returns the tag name captured inside script/style/svg pieces: drop those.
		$out = ''; $n = count( $p );
		for ( $i = 0; $i < $n; $i++ ) {
			if ( $i > 0 && in_array( strtolower( $p[ $i ] ), [ 'script', 'style', 'svg' ], true ) && preg_match( '#^<' . $p[ $i ] . '\b#i', $p[ $i - 1 ] ) ) { continue; }
			$out .= $p[ $i ];
		}
		$out = self::carry( $out, $new, 'a', [ 'href' ] );
		return self::carry( $out, $new, 'img', [ 'src', 'alt' ] );
	}

	/** Carries changed attributes over when both versions have the same number of those tags. */
	private static function carry( $html, $new, $tag, array $attrs ) {
		$re = '#<' . $tag . '\b[^>]*>#i';
		$strip = static function ( $h ) { return preg_replace( '#<!--.*?-->|<(script|style)\b.*?</\1\s*>#is', '', $h ); };
		preg_match_all( $re, $strip( $new ), $m );
		$theirs = $m[0];
		if ( preg_match_all( $re, $strip( $html ) ) !== count( $theirs ) ) { return $html; }
		$i = 0;
		return preg_replace_callback( '#<!--.*?-->|<(?:script|style)\b.*?</(?:script|style)\s*>|<' . $tag . '\b[^>]*>#is', static function ( $x ) use ( &$i, $theirs, $attrs, $tag ) {
			if ( ! preg_match( '#^<' . $tag . '\b#i', $x[0] ) || preg_match( '#^<(script|style)#i', $x[0] ) ) { return $x[0]; }
			$t = $theirs[ $i++ ] ?? '';
			foreach ( $attrs as $at ) {
				if ( preg_match( '#\s' . $at . '="([^"]*)"#i', $t, $n ) && '' !== $n[1] && ! preg_match( '#^\s*(javascript|data):#i', $n[1] ) ) {
					$x[0] = preg_replace_callback( '#(\s' . $at . '=")[^"]*(")#i', static function ( $y ) use ( $n ) { return $y[1] . $n[1] . $y[2]; }, $x[0], 1 );
				}
			}
			return $x[0];
		}, $html );
	}

	/* ─── REST ─── */

	public static function status() {
		$out = [];
		foreach ( array_keys( (array) get_option( self::OPT, [] ) ) as $id ) {
			$out[] = [ 'id' => (int) $id, 'title' => get_the_title( $id ), 'mode' => get_post_meta( $id, '_elementor_edit_mode', true ), 'copy_kept' => (bool) get_post_meta( $id, self::GOOD, true ), 'same_as_live' => get_post_meta( $id, self::GOOD, true ) === get_post_meta( $id, '_elementor_data', true ) ];
		}
		return [ 'pages' => $out, 'clean_head' => (bool) get_option( self::OPT_CLEAN ) ];
	}

	/** POST /repair — { add: [ids], remove: [ids], clean_head?: bool, test?: { id, layout } } */
	public static function save( WP_REST_Request $r ) {
		$l = (array) get_option( self::OPT, [] );
		foreach ( (array) $r->get_param( 'remove' ) as $id ) { unset( $l[ (int) $id ] ); delete_post_meta( (int) $id, self::GOOD ); }
		foreach ( (array) $r->get_param( 'add' ) as $id ) {
			$data = get_post_meta( (int) $id, '_elementor_data', true );
			if ( is_string( $data ) && is_array( json_decode( $data, true ) ) ) { $l[ (int) $id ] = 1; update_post_meta( (int) $id, self::GOOD, wp_slash( $data ) ); }
		}
		update_option( self::OPT, $l, false );
		if ( null !== $r->get_param( 'clean_head' ) ) { update_option( self::OPT_CLEAN, $r->get_param( 'clean_head' ) ? 1 : 0, true ); }
		$out = [ 'ok' => true ] + self::status();
		// Dry run: what a save of this layout would become. Nothing is stored.
		$t = $r->get_param( 'test' );
		if ( is_array( $t ) ) {
			$fixes = [];
			$good  = json_decode( (string) get_post_meta( (int) ( $t['id'] ?? 0 ), self::GOOD, true ), true );
			$new   = json_decode( (string) ( $t['layout'] ?? '' ), true );
			if ( is_array( $good ) && is_array( $new ) ) { $out['test'] = [ 'layout' => self::repair_layout( $good, $new, $fixes ), 'fixes' => $fixes ]; }
		}
		return $out;
	}

	/* ─── clean head ─── */

	public static function clean_start() {
		if ( ! get_option( self::OPT_CLEAN ) || is_admin() || is_feed() || is_customize_preview() || isset( $_GET['elementor-preview'] ) ) { return; } // phpcs:ignore WordPress.Security.NonceVerification
		ob_start( [ __CLASS__, 'clean' ] );
	}

	/**
	 * Only touches <link rel="stylesheet"> tags that point at this site's /wp-content/*.css files
	 * that no longer exist (any scheme, with or without a stray trailing dot on the host): those
	 * links are dropped. Nothing else in the page is changed, so SEO output (titles, meta, schema,
	 * icons, canonical) stays exactly as the site's SEO plugin prints it.
	 */
	public static function clean( $html ) {
		if ( false === stripos( $html, '</head>' ) ) { return $html; }
		$host = preg_quote( rtrim( (string) wp_parse_url( home_url(), PHP_URL_HOST ), '.' ), '#' );
		$out  = preg_replace_callback( '#<link\b[^>]*>[ \t]*\r?\n?#i', static function ( $m ) use ( $host ) {
			if ( ! preg_match( '#\brel=["\']stylesheet["\']#i', $m[0] ) || ! preg_match( '#\bhref=["\'](?:https?:)?//' . $host . '\.?(/wp-content/[^"\'?\#]+\.css)#i', $m[0], $u ) ) { return $m[0]; }
			$rel = substr( rawurldecode( $u[1] ), strlen( '/wp-content' ) );
			return ( false === strpos( $rel, '..' ) && ! file_exists( WP_CONTENT_DIR . $rel ) ) ? '' : $m[0];
		}, $html );
		return null === $out ? $html : $out;
	}
}
CB_Page_Repair::init();
