#!/bin/bash
# Builds SixSpeed.apk: Go engine (arm64 + armv7) in jniLibs, Java WebView app.
set -e
VER=${1:?version}
CODE=${2:?versioncode}
T=/workspace/work/.tools/android
export JAVA_HOME=$T/jdk PATH=$T/jdk/bin:/workspace/work/.tools/g122/go/bin:$PATH
export GOPATH=/workspace/work/.tools/gopath GOFLAGS=-mod=mod GOTOOLCHAIN=auto CGO_ENABLED=0
AAPT2=$T/sdktools/build-tools/aapt2
ZIPALIGN=$T/sdktools/build-tools/zipalign
AJAR=$T/platform/android-34/android.jar
BT=$T/bt/android-14/lib
HERE=$(cd "$(dirname "$0")" && pwd)
B=$HERE/build
rm -rf $B && mkdir -p $B/lib/arm64-v8a $B/lib/armeabi-v7a $B/classes $B/dex
cd $HERE/..
GOOS=android GOARCH=arm64 go build -trimpath -ldflags "-s -w -checklinkname=0" -o $B/lib/arm64-v8a/libsixspeed.so .
GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags "-s -w" -o $B/lib/armeabi-v7a/libsixspeed.so .
cd $HERE
$AAPT2 compile --dir res -o $B/res.zip
$AAPT2 link -o $B/base.apk -I $AJAR --manifest AndroidManifest.xml --java $B/gen \
  --min-sdk-version 21 --target-sdk-version 34 --version-code $CODE --version-name $VER $B/res.zip
javac --release 8 -nowarn -encoding UTF-8 -classpath $AJAR -d $B/classes \
  $(find src $B/gen -name '*.java')
java -cp $BT/d8.jar com.android.tools.r8.D8 --release --min-api 21 --lib $AJAR --output $B/dex $(find $B/classes -name '*.class')
cd $B && cp base.apk unsigned.apk && zip -q -j unsigned.apk dex/classes.dex && zip -q -9 -r unsigned.apk lib
$ZIPALIGN -f -p 4 unsigned.apk aligned.apk
KS=$T/sixspeed-release.jks
if [ ! -f $KS ]; then
  keytool -genkeypair -keystore $KS -storepass sixspeed -keypass sixspeed -alias sixspeed -keyalg RSA -keysize 2048 -validity 20000 -dname "CN=SixSpeed, O=sahand363"
fi
java -jar $BT/apksigner.jar sign --ks $KS --ks-pass pass:sixspeed --key-pass pass:sixspeed --out $HERE/../../sixspeed-$VER.apk aligned.apk
java -jar $BT/apksigner.jar verify $HERE/../../sixspeed-$VER.apk && ls -la $HERE/../../sixspeed-$VER.apk
