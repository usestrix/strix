#!/bin/sh
set -eu

# Offline regression check: build and sign an Activity holding a Parcelable with
# an anonymous Creator (older D8 builds crashed on this shape).
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

java -version
javac -version | grep '^javac 25\.'
d8 --version | grep '9\.6\.3'
r8 --version | grep '9\.6\.3'
apktool --version
test -f "$ANDROID_HOME/platforms/android-35/android.jar"
test -f "$ANDROID_SDK_ROOT/platforms/android-29/android.jar"

mkdir -p src/org/strix/buildcheck res/values classes dex
cat > src/org/strix/buildcheck/MainActivity.java <<'EOF'
package org.strix.buildcheck;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.os.Parcel;
import android.os.Parcelable;
import android.widget.TextView;

public class MainActivity extends Activity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView result = new TextView(this);
        result.setText("APK build tools OK");
        setContentView(result);
    }

    public static class Payload implements Parcelable {
        public static final Creator<Payload> CREATOR = new Creator<Payload>() {
            public Payload createFromParcel(Parcel source) {
                return new Payload(source);
            }

            public Payload[] newArray(int size) {
                return new Payload[size];
            }
        };

        private final Intent intent;
        private final String message;

        public Payload(Parcel source) {
            intent = source.readParcelable(Intent.class.getClassLoader());
            message = source.readString();
        }

        public int describeContents() {
            return 0;
        }

        public void writeToParcel(Parcel destination, int flags) {
            destination.writeParcelable(intent, flags);
            destination.writeString(message);
        }
    }
}
EOF
cat > res/values/strings.xml <<'EOF'
<resources><string name="app_name">APK Build Check</string></resources>
EOF
cat > AndroidManifest.xml <<'EOF'
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="org.strix.buildcheck">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35" />
    <application android:label="@string/app_name">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
EOF

javac --release 8 -classpath "$ANDROID_HOME/platforms/android-35/android.jar" \
    -d classes src/org/strix/buildcheck/*.java
d8 --min-api 24 --lib "$ANDROID_HOME/platforms/android-35/android.jar" \
    --output dex classes/org/strix/buildcheck/*.class
aapt2 compile --dir res -o resources.zip
aapt2 link -I "$ANDROID_HOME/platforms/android-29/android.jar" \
    --manifest AndroidManifest.xml resources.zip -o unsigned.apk
zip -q -j unsigned.apk dex/classes.dex
zipalign -f 4 unsigned.apk aligned.apk
keytool -genkeypair -noprompt -keystore test.p12 -storepass testing \
    -keypass testing -alias test -keyalg RSA -dname 'CN=APK build check'
apksigner sign --ks test.p12 --ks-pass pass:testing \
    --out signed.apk aligned.apk
apksigner verify --verbose signed.apk
zipalign -c 4 signed.apk
aapt dump badging signed.apk | grep "package: name='org.strix.buildcheck'"
apktool decode --force --no-src signed.apk -o decoded
test -f decoded/AndroidManifest.xml
test -s dex/classes.dex
echo 'Android APK compile/package/sign/verify smoke test passed.'
