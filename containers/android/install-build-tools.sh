#!/bin/sh
set -eu

# Use native Kali binaries on both amd64 and arm64. Google's Linux SDK native
# executables are x86-64; the Java-based R8/D8 compiler works on either host.
mkdir -p /usr/share/man/man1
apt-get update
apt-get install -y --no-install-recommends \
    openjdk-25-jdk-headless aapt apksigner zipalign apktool zip unzip curl

ln -sfn "/usr/lib/jvm/java-25-openjdk-$(dpkg --print-architecture)" /opt/java
export JAVA_HOME=/opt/java
export PATH="$JAVA_HOME/bin:$PATH"

sdk=/usr/lib/android-sdk
downloads=$(mktemp -d)
trap 'rm -rf "$downloads"' EXIT

download_verified() {
    url=$1
    destination=$2
    checksum=$3
    curl -fsSL --retry 3 "$url" -o "$destination"
    printf '%s  %s\n' "$checksum" "$destination" | sha256sum -c -
}

download_verified \
    https://dl.google.com/android/repository/platform-35_r02.zip \
    "$downloads/platform-35.zip" \
    0988cacad01b38a18a47bac14a0695f246bc76c1b06c0eeb8eb0dc825ab0c8e0
download_verified \
    https://dl.google.com/android/repository/platform-29_r05.zip \
    "$downloads/platform-29.zip" \
    951da8bf175254da74626824f919bd28def64f8828f29dd3b124a535cf4049d8

# Keep the SDK platform metadata alongside android.jar so ordinary SDK discovery
# works. API 29 is the resource-linking fallback for Kali's older native aapt2.
mkdir -p "$sdk/platforms" "$downloads/platform-29"
unzip -q "$downloads/platform-35.zip" -d "$sdk/platforms"
unzip -q "$downloads/platform-29.zip" -d "$downloads/platform-29"
mv "$downloads/platform-29/android-10" "$sdk/platforms/android-29"

mkdir -p "$sdk/build-tools/debian/lib"
download_verified \
    https://dl.google.com/dl/android/maven2/com/android/tools/r8/9.6.3/r8-9.6.3.jar \
    "$sdk/build-tools/debian/lib/r8.jar" \
    1b6a1ae2e088c7821256c71e1e5df7b0d0b1e4ed397bede779bfe116754895ac

# Expose a coherent build-tools directory as well as commands on PATH.
for tool in aapt aapt2 apksigner zipalign; do
    if [ ! -e "$sdk/build-tools/debian/$tool" ]; then
        ln -s "/usr/bin/$tool" "$sdk/build-tools/debian/$tool"
    fi
done
cat > "$sdk/build-tools/debian/d8" <<'EOF'
#!/bin/sh
exec "${JAVA_HOME:-/opt/java}/bin/java" -cp /usr/lib/android-sdk/build-tools/debian/lib/r8.jar \
    com.android.tools.r8.D8 "$@"
EOF
cat > "$sdk/build-tools/debian/r8" <<'EOF'
#!/bin/sh
exec "${JAVA_HOME:-/opt/java}/bin/java" -cp /usr/lib/android-sdk/build-tools/debian/lib/r8.jar \
    com.android.tools.r8.R8 "$@"
EOF
chmod 0755 "$sdk/build-tools/debian/d8" "$sdk/build-tools/debian/r8"
ln -sfn "$sdk/build-tools/debian/d8" /usr/local/bin/d8
ln -sfn "$sdk/build-tools/debian/r8" /usr/local/bin/r8

# Debian login shells reset PATH. Preserve the JDK and SDK discovery variables
# for both terminal tools and direct container commands.
cat > /etc/profile.d/android-build-tools.sh <<'EOF'
export JAVA_HOME="${JAVA_HOME:-/opt/java}"
export ANDROID_HOME="${ANDROID_HOME:-/usr/lib/android-sdk}"
export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-$ANDROID_HOME}"
export PATH="$JAVA_HOME/bin:$PATH"
EOF
chmod -R a+rX "$sdk"
