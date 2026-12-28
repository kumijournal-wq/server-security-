"use strict";

// Fixed PHP for a single-file plugin. No URL, HTML, diagnosis text or user input
// becomes PHP. The feature IDs only select pre-reviewed blocks below.
(() => {
  const features = Object.freeze([
    {
      id:"generator", numbers:[27], title:"WordPressのバージョン表示を減らす",
      description:"公開ページでWordPress標準のgeneratorメタタグを外します。テーマや他のプラグインの独自出力は残ります。",
      verify:"ページのHTMLと連携サービスを確認し、本体・テーマ・プラグインの更新も継続してください。"
    },
    {
      id:"assets", numbers:[40], title:"スクリプトとCSSの読み込みをHTTPSに統一",
      description:"WordPressが登録した同一ホストのHTTP参照をHTTPSに変更します。画像、直書きのタグ、別ホストやポート指定のあるURLは対象外です。",
      verify:"対象ファイルがHTTPSで取得できること、表示・メニュー・フォーム・決済の動作を確認してください。"
    },
    {
      id:"noopener", numbers:[48], title:"別タブから開いた元ページへの参照を制限",
      description:"投稿・固定ページの本文で、別タブを開くリンクにnoopenerを追加します。openerを明示したリンクは維持します。",
      verify:"別タブで行う認証や決済を確認してください。openerが必要なリンクは個別に見直してください。"
    },
    {
      id:"canonical", numbers:[57], title:"正規URLをHTTPSに統一",
      description:"WordPress標準の正規URLのうちサイトと同じホストでポート指定のないHTTP参照を変更します。",
      verify:"投稿と固定ページで正規URLが1件だけあり、意図したHTTPSのページを指すことを確認してください。SEOプラグインの設定も確認してください。"
    }
  ].map(row => Object.freeze({...row,numbers:Object.freeze(row.numbers)})));

  const header = `<?php
/**
 * Plugin Name: Site Signal – WordPress 公開ページの修正
 * Description: 選択した設定をHTTPSの公開ページに適用します。停止すると元の出力に戻ります。キャッシュも更新してください。
 * Version: 1.0.0
 * Requires at least: 6.5
 * Requires PHP: 7.4
 * Update URI: false
 * License: GPL-2.0-or-later
 */

defined( 'ABSPATH' ) || exit;

add_action( 'template_redirect', static function () {
    if ( ! function_exists( 'wp_is_rest_endpoint' ) || ! is_ssl() || is_admin()
        || wp_doing_ajax() || wp_doing_cron() || wp_is_rest_endpoint() || wp_is_json_request()
        || is_feed() || is_embed() || is_preview() || is_customize_preview() || is_robots() ) {
        return;
    }
`;
  const generator = `
    // No.27
    remove_action( 'wp_head', 'wp_generator' );
`;
  const https = String.raw`
    // Only literal HTTP references to the configured home host on the default port.
    $upgrade = static function ( $url ) {
        if ( ! is_string( $url ) || wp_is_rest_endpoint()
            || ! preg_match( '~\Ahttp://([a-z0-9.-]+)(?=[/?#]|\z)~i', $url, $source )
            || preg_match( '~[\x00-\x20\x5c\x7f]~', $url )
            || ! preg_match( '~\Ahttps://([a-z0-9.-]+)(?=/|\z)~i', home_url( '/' ), $home )
            || 0 !== strcasecmp( $source[1], $home[1] ) ) {
            return $url;
        }
        return 'https:' . substr( $url, 5 );
    };
`;
  const assets = `
    // No.40
    add_filter( 'script_loader_src', $upgrade, 20 );
    add_filter( 'style_loader_src', $upgrade, 20 );
`;
  const canonical = `
    // No.57
    add_filter( 'get_canonical_url', $upgrade, 20 );
`;
  const noopener = String.raw`
    // No.48
    add_filter( 'the_content', static function ( $content ) {
        if ( ! is_string( $content ) || ! is_singular() || ! is_main_query() || ! in_the_loop()
            || wp_is_rest_endpoint() || ! class_exists( 'WP_HTML_Tag_Processor' ) ) {
            return $content;
        }
        $html = new WP_HTML_Tag_Processor( $content );
        while ( $html->next_tag( 'A' ) ) {
            $target = $html->get_attribute( 'target' );
            $rel    = $html->get_attribute( 'rel' );
            if ( ! is_string( $target ) || 0 !== strcasecmp( '_blank', $target )
                || ! is_string( $html->get_attribute( 'href' ) )
                || ( null !== $rel && ! is_string( $rel ) )
                || preg_match( '/(?:^|[\t\n\f\r ])(?:opener|noopener|noreferrer)(?:[\t\n\f\r ]|$)/i', (string) $rel ) ) {
                continue;
            }
            $html->set_attribute( 'rel', ( '' !== (string) $rel ? $rel . ' ' : '' ) . 'noopener' );
        }
        return $html->get_updated_html();
    }, 20 );
`;

  function render(selectedIds) {
    if (!Array.isArray(selectedIds) || !selectedIds.length || selectedIds.length > features.length)
      throw new Error("WordPressの修正項目を選択してください。");
    const chosen = new Set(selectedIds);
    if (chosen.size !== selectedIds.length || [...chosen].some(id => !features.some(row => row.id === id)))
      throw new Error("WordPressの修正項目が不正または重複しています。");
    return header +
      (chosen.has("generator") ? generator : "") +
      (chosen.has("assets") || chosen.has("canonical") ? https : "") +
      (chosen.has("assets") ? assets : "") +
      (chosen.has("noopener") ? noopener : "") +
      (chosen.has("canonical") ? canonical : "") +
      "}, 20 );\n";
  }
  const api = Object.freeze({features, render});
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else globalThis.SiteWpPlugin = api;
})();
