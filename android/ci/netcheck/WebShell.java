// SPDX-License-Identifier: GPL-3.0
package org.ruleproxy.netcheck;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;

/** Chromium WebAPK contract fixture. Only the separate host UID has INTERNET. */
public final class WebShell extends Activity {
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        String start, host;
        try {
            Bundle metadata = getPackageManager().getApplicationInfo(getPackageName(), PackageManager.GET_META_DATA).metaData;
            start = metadata.getString("org.chromium.webapk.shell_apk.startUrl");
            host = metadata.getString("org.chromium.webapk.shell_apk.runtimeHost");
        } catch (PackageManager.NameNotFoundException e) {
            throw new IllegalStateException(e);
        }
        if (!"https://webapp.example.net/pinned".equals(start) && !"https://www.example.com/".equals(start)) {
            finish();
            return;
        }
        Intent browse = new Intent(Intent.ACTION_VIEW, Uri.parse(start)).addCategory(Intent.CATEGORY_BROWSABLE);
        if ("com.android.chrome".equals(host) && "https://www.example.com/".equals(start)) {
            // Separate QA shell for an installed Chrome. Use a disposable
            // Custom Tab so we never replace an existing browser tab.
            Bundle options = new Bundle();
            options.putBinder("android.support.customtabs.extra.SESSION", null);
            browse.putExtras(options);
        } else if (!"org.ruleproxy.netcheck".equals(host)) {
            finish();
            return;
        }
        startActivity(browse.setPackage(host));
        finish();
    }
}
