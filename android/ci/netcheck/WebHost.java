// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy.netcheck;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

/** Chromium renderer. Only the CI fixture origins and IANA example pages are allowed. */
public final class WebHost extends Activity {
    private WebView page;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        String target = getIntent().getDataString();
        if (!"https://webapp.example.net/pinned".equals(target)
                && !"https://browser.example.net/pinned".equals(target)
                && !"https://example.com/".equals(target)
                && !"https://www.example.com/".equals(target)) {
            finish();
            return;
        }
        page = new WebView(this);
        page.setWebViewClient(new WebViewClient() {
            @Override public void onReceivedError(WebView view, WebResourceRequest request,
                                                  WebResourceError error) {
                if (request.isForMainFrame()) Log.w("RouteWeb", "Error " + error.getErrorCode());
            }
        });
        page.setWebChromeClient(new WebChromeClient() {
            @Override public void onReceivedTitle(WebView view, String title) {
                if ("RuleProxy".equals(title) || "Example Domain".equals(title))
                    Log.i("RouteWeb", "Loaded " + title);
            }
        });
        page.getSettings().setAllowFileAccess(false);
        page.getSettings().setAllowContentAccess(false);
        page.getSettings().setCacheMode(WebSettings.LOAD_NO_CACHE);
        setContentView(page);
        page.loadUrl(target);
    }

    @Override protected void onDestroy() {
        if (page != null) page.destroy();
        super.onDestroy();
    }
}
