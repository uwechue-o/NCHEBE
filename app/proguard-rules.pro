# Nchebe uses Bouncy Castle's low-level API directly (no JCA provider, no reflection), so R8
# can shrink it freely. These classes reference optional JDK APIs absent on Android.
-dontwarn javax.naming.**
-dontwarn org.bouncycastle.jsse.**
-dontwarn org.bouncycastle.jce.provider.**
-dontwarn org.bouncycastle.x509.**
