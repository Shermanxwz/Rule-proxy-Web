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
        String start;
        try {
            start = getPackageManager().getApplicationInfo(getPackageName(), PackageManager.GET_META_DATA)
                    .metaData.getString("org.chromium.webapk.shell_apk.startUrl");
        } catch (PackageManager.NameNotFoundException e) {
            throw new IllegalStateException(e);
        }
        if (!"https://webapp.example.net/pinned".equals(start) && !"https://www.example.com/".equals(start)) {
            finish();
            return;
        }
        startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(start))
                .addCategory(Intent.CATEGORY_BROWSABLE).setPackage("org.ruleproxy.netcheck"));
        finish();
    }
}
