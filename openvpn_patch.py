#!/usr/bin/env python3
"""Adds OpenVPN (OpenVPN 3 Core) to KarasuNet. Run AFTER patch.py: python3 openvpn_patch.py <repo>"""
import sys, pathlib
root = pathlib.Path(sys.argv[1]) / 'V2rayNG/app'
J = root / 'src/main/java/com/v2ray/ang'

def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.lstrip('\n'), encoding='utf-8')

def sub(path, old, new):
    s = path.read_text(encoding='utf-8')
    assert s.count(old) >= 1, f'anchor not found in {path.name}: {old!r}'
    path.write_text(s.replace(old, new, 1), encoding='utf-8')

write(root / 'src/main/cpp/openvpn/CMakeLists.txt', r'''
cmake_minimum_required(VERSION 3.22)
project(karasuovpn CXX C)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
include(FetchContent)

macro(fetch name repo tag)
  FetchContent_Declare(${name} GIT_REPOSITORY ${repo} GIT_TAG ${tag} GIT_SHALLOW TRUE
    SOURCE_SUBDIR no_build ${ARGN})
  FetchContent_MakeAvailable(${name})
endmacro()

fetch(openvpn3 https://github.com/OpenVPN/openvpn3.git release/3.11.3)
# OpenVPN 3 needs its own patches on top of asio
fetch(asio https://github.com/chriskohlhoff/asio.git asio-1-24-0
  PATCH_COMMAND sh -c "git checkout -q . && git apply --ignore-whitespace ${openvpn3_SOURCE_DIR}/deps/asio/patches/*.patch")
fetch(lz4 https://github.com/lz4/lz4.git v1.9.4)

set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(mbedtls GIT_REPOSITORY https://github.com/Mbed-TLS/mbedtls.git
  GIT_TAG v2.28.8 GIT_SHALLOW TRUE)
FetchContent_MakeAvailable(mbedtls)

add_library(karasuovpn SHARED ovpn_jni.cpp
  ${openvpn3_SOURCE_DIR}/openvpn/crypto/data_epoch.cpp
  ${lz4_SOURCE_DIR}/lib/lz4.c)
target_include_directories(karasuovpn PRIVATE
  ${openvpn3_SOURCE_DIR} ${asio_SOURCE_DIR}/asio/include ${lz4_SOURCE_DIR}/lib)
target_compile_definitions(karasuovpn PRIVATE USE_ASIO ASIO_STANDALONE ASIO_NO_DEPRECATED USE_MBEDTLS HAVE_LZ4)
target_link_libraries(karasuovpn PRIVATE mbedtls mbedx509 mbedcrypto)
if(ANDROID)
  target_link_libraries(karasuovpn PRIVATE log)
endif()
''')

write(root / 'src/main/cpp/openvpn/ovpn_jni.cpp', r'''
#include <jni.h>
#include <mutex>
#include <string>
#include <client/ovpncli.cpp>

using namespace openvpn;

static JavaVM *vm;
static std::mutex lock;
static ClientAPI::OpenVPNClient *current;

class Client : public ClientAPI::OpenVPNClient
{
  public:
    explicit Client(jobject s) : svc(s) {}

    bool socket_protect(openvpn_io::detail::socket_type fd, std::string, bool) override
    {
        return call("protect", "(I)Z", (jint)fd);
    }
    bool tun_builder_new() override { return call("tunNew", "()Z"); }
    bool tun_builder_set_layer(int layer) override { return layer == 3; }
    bool tun_builder_set_remote_address(const std::string &, bool) override { return true; }
    bool tun_builder_add_address(const std::string &a, int prefix, const std::string &, bool v6, bool) override
    {
        return callStr("tunAddress", "(Ljava/lang/String;I)Z", a, prefix);
    }
    bool tun_builder_reroute_gw(bool v4, bool v6, unsigned int) override
    {
        return call("tunReroute", "(ZZ)Z", (jboolean)v4, (jboolean)v6);
    }
    bool tun_builder_add_route(const std::string &a, int prefix, int, bool) override
    {
        return callStr("tunRoute", "(Ljava/lang/String;I)Z", a, prefix);
    }
    bool tun_builder_exclude_route(const std::string &a, int prefix, int, bool) override
    {
        return callStr("tunExclude", "(Ljava/lang/String;I)Z", a, prefix);
    }
    bool tun_builder_set_dns_options(const DnsOptions &dns) override
    {
        for (const auto &server : dns.servers)
            for (const auto &a : server.second.addresses)
                callStr("tunDns", "(Ljava/lang/String;I)Z", a.address, 0);
        for (const auto &d : dns.search_domains)
            callStr("tunDomain", "(Ljava/lang/String;I)Z", d.domain, 0);
        return true;
    }
    bool tun_builder_set_mtu(int mtu) override { return call("tunMtu", "(I)Z", (jint)mtu); }
    bool tun_builder_set_session_name(const std::string &) override { return true; }
    int tun_builder_establish() override
    {
        JNIEnv *e = env();
        jmethodID m = method(e, "tunEstablish", "()I");
        jint fd = e->CallIntMethod(svc, m);
        return clear(e) ? -1 : fd;
    }
    void tun_builder_teardown(bool) override {}
    bool pause_on_connection_timeout() override { return false; }
    void event(const ClientAPI::Event &ev) override
    {
        report(ev.name, ev.info, ev.fatal);
    }
    void acc_event(const ClientAPI::AppCustomControlMessageEvent &) override {}
    void log(const ClientAPI::LogInfo &) override {}
    void external_pki_cert_request(ClientAPI::ExternalPKICertRequest &r) override
    {
        r.error = true;
        r.errorText = "external PKI is not supported";
    }
    void external_pki_sign_request(ClientAPI::ExternalPKISignRequest &r) override
    {
        r.error = true;
        r.errorText = "external PKI is not supported";
    }

    void report(const std::string &name, const std::string &info, bool fatal)
    {
        JNIEnv *e = env();
        jstring n = e->NewStringUTF(name.c_str());
        jstring i = e->NewStringUTF(info.c_str());
        e->CallVoidMethod(svc, method(e, "onEvent", "(Ljava/lang/String;Ljava/lang/String;Z)V"), n, i, (jboolean)fatal);
        clear(e);
        e->DeleteLocalRef(n);
        e->DeleteLocalRef(i);
    }

  private:
    jobject svc;

    JNIEnv *env()
    {
        JNIEnv *e = nullptr;
        if (vm->GetEnv((void **)&e, JNI_VERSION_1_6) != JNI_OK)
#ifdef __ANDROID__
            vm->AttachCurrentThread(&e, nullptr);
#else
            vm->AttachCurrentThread((void **)&e, nullptr);
#endif
        return e;
    }
    jmethodID method(JNIEnv *e, const char *name, const char *sig)
    {
        jclass c = e->GetObjectClass(svc);
        jmethodID m = e->GetMethodID(c, name, sig);
        e->DeleteLocalRef(c);
        return m;
    }
    static bool clear(JNIEnv *e)
    {
        if (!e->ExceptionCheck())
            return false;
        e->ExceptionClear();
        return true;
    }
    template <typename... A>
    bool call(const char *name, const char *sig, A... args)
    {
        JNIEnv *e = env();
        jboolean ok = e->CallBooleanMethod(svc, method(e, name, sig), args...);
        return !clear(e) && ok;
    }
    bool callStr(const char *name, const char *sig, const std::string &s, int n)
    {
        JNIEnv *e = env();
        jstring js = e->NewStringUTF(s.c_str());
        bool ok = call(name, sig, js, (jint)n);
        e->DeleteLocalRef(js);
        return ok;
    }
};

static std::string str(JNIEnv *e, jstring s)
{
    const char *c = e->GetStringUTFChars(s, nullptr);
    std::string out(c);
    e->ReleaseStringUTFChars(s, c);
    return out;
}

extern "C" JNIEXPORT void JNICALL
Java_com_v2ray_ang_openvpn_OvpnService_nativeConnect(JNIEnv *e, jobject self, jstring config, jstring user, jstring pass)
{
    e->GetJavaVM(&vm);
    jobject svc = e->NewGlobalRef(self);
    {
        Client client(svc);
        try
        {
            ClientAPI::Config cfg;
            cfg.content = str(e, config);
            cfg.guiVersion = "KarasuNet";
            const ClientAPI::EvalConfig eval = client.eval_config(cfg);
            if (eval.error)
                client.report("CONFIG_ERROR", eval.message, true);
            else
            {
                ClientAPI::ProvideCreds creds;
                creds.username = str(e, user);
                creds.password = str(e, pass);
                if (!creds.username.empty())
                    client.provide_creds(creds);
                {
                    std::lock_guard<std::mutex> g(lock);
                    current = &client;
                }
                const ClientAPI::Status status = client.connect();
                if (status.error)
                    client.report(status.status, status.message, true);
            }
        }
        catch (const std::exception &ex)
        {
            client.report("ERROR", ex.what(), true);
        }
        std::lock_guard<std::mutex> g(lock);
        current = nullptr;
    }
    e->DeleteGlobalRef(svc);
}

extern "C" JNIEXPORT void JNICALL
Java_com_v2ray_ang_openvpn_OvpnService_nativeStop(JNIEnv *, jobject)
{
    std::lock_guard<std::mutex> g(lock);
    if (current)
        current->stop();
}
''')

write(J / 'openvpn/OvpnService.kt', r'''
package com.v2ray.ang.openvpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.v2ray.ang.R
import com.v2ray.ang.core.LauncherManager
import kotlinx.coroutines.flow.MutableStateFlow
import java.net.InetAddress
import kotlin.concurrent.thread

class OvpnService : VpnService() {
    companion object {
        const val ACTION_STOP = "com.v2ray.ang.openvpn.STOP"
        val state = MutableStateFlow("DISCONNECTED")

        @Volatile
        var running = false
    }

    private var builder: Builder? = null

    private external fun nativeConnect(config: String, user: String, pass: String)
    private external fun nativeStop()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val config = intent?.getStringExtra("config")
        if (intent?.action == ACTION_STOP || config == null) {
            if (running) nativeStop() else stopSelf()
            return START_NOT_STICKY
        }
        if (running) return START_NOT_STICKY
        running = true
        startForeground(7301, notification())
        state.value = "CONNECTING"
        LauncherManager.stopService(this) // only one VPN can be active
        val user = intent.getStringExtra("user").orEmpty()
        val pass = intent.getStringExtra("pass").orEmpty()
        thread(name = "openvpn") {
            try {
                System.loadLibrary("karasuovpn")
                Thread.sleep(800) // let the V2Ray tunnel close first
                nativeConnect(config, user, pass)
            } catch (e: Throwable) {
                state.value = "ERROR ${e.message}"
            } finally {
                running = false
                if (state.value == "CONNECTED" || state.value == "CONNECTING") state.value = "DISCONNECTED"
                stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        if (running) nativeStop()
    }

    private fun notification(): Notification {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("openvpn", "OpenVPN", NotificationManager.IMPORTANCE_LOW)
        )
        return Notification.Builder(this, "openvpn")
            .setSmallIcon(R.drawable.ic_routing_24dp)
            .setContentTitle("KarasuNet OpenVPN")
            .build()
    }

    // Called from native code
    fun onEvent(name: String, info: String, fatal: Boolean) {
        if (fatal) state.value = "ERROR $name $info"
        else if (name == "CONNECTED" || name == "RECONNECTING" || name == "DISCONNECTED") state.value = name
    }

    fun tunNew(): Boolean {
        builder = Builder().setSession("KarasuNet OpenVPN")
        return true
    }

    fun tunAddress(a: String, prefix: Int): Boolean = builder?.addAddress(a, prefix) != null
    fun tunRoute(a: String, prefix: Int): Boolean = builder?.addRoute(a, prefix) != null

    fun tunExclude(a: String, prefix: Int): Boolean {
        if (Build.VERSION.SDK_INT >= 33) builder?.excludeRoute(IpPrefix(InetAddress.getByName(a), prefix))
        return true
    }

    fun tunReroute(v4: Boolean, v6: Boolean): Boolean {
        if (v4) builder?.addRoute("0.0.0.0", 0)
        if (v6) builder?.addRoute("::", 0)
        return true
    }

    fun tunDns(a: String, unused: Int): Boolean = builder?.addDnsServer(a) != null
    fun tunDomain(d: String, unused: Int): Boolean = builder?.addSearchDomain(d) != null
    fun tunMtu(mtu: Int): Boolean = builder?.setMtu(mtu) != null

    // The native core owns the file descriptor after detachFd()
    fun tunEstablish(): Int = builder?.establish()?.let(ParcelFileDescriptor::detachFd) ?: -1
}
''')

write(J / 'openvpn/OvpnActivity.kt', r'''
package com.v2ray.ang.openvpn

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import java.io.File

class OvpnActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val file = File(filesDir, "karasu.ovpn")
        val prefs = getSharedPreferences("openvpn", MODE_PRIVATE)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme(primary = Color(0xFFD32F2F), onPrimary = Color.White)) {
                var hasFile by remember { mutableStateOf(file.exists()) }
                var user by remember { mutableStateOf(prefs.getString("user", "").orEmpty()) }
                var pass by remember { mutableStateOf("") }
                val state by OvpnService.state.collectAsState()

                fun start() {
                    prefs.edit().putString("user", user).apply()
                    startForegroundService(
                        Intent(this, OvpnService::class.java)
                            .putExtra("config", file.readText())
                            .putExtra("user", user)
                            .putExtra("pass", pass)
                    )
                }
                val permission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
                    if (it.resultCode == RESULT_OK) start()
                }
                val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
                    val bytes = uri?.let { u ->
                        contentResolver.openInputStream(u)?.use { it.readBytes() }
                    }
                    if (bytes != null && bytes.size <= 512 * 1024) {
                        file.writeBytes(bytes)
                        hasFile = true
                    }
                }
                val active = state == "CONNECTED" || state == "CONNECTING" || state == "RECONNECTING"

                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.safeDrawingPadding().padding(20.dp), Arrangement.spacedBy(12.dp)) {
                        Text("OpenVPN", style = MaterialTheme.typography.headlineMedium)
                        Text(state)
                        OutlinedButton({ picker.launch(arrayOf("*/*")) }, Modifier.fillMaxWidth()) {
                            Text(if (hasFile) "Replace .ovpn file" else "Import .ovpn file")
                        }
                        OutlinedTextField(user, { user = it }, Modifier.fillMaxWidth(), label = { Text("Username") }, singleLine = true)
                        OutlinedTextField(
                            pass, { pass = it }, Modifier.fillMaxWidth(), label = { Text("Password") },
                            singleLine = true, visualTransformation = PasswordVisualTransformation()
                        )
                        Button(
                            {
                                if (active) {
                                    startService(Intent(this@OvpnActivity, OvpnService::class.java).setAction(OvpnService.ACTION_STOP))
                                } else {
                                    val ask = VpnService.prepare(this@OvpnActivity)
                                    if (ask != null) permission.launch(ask) else start()
                                }
                            },
                            Modifier.fillMaxWidth(), enabled = hasFile
                        ) { Text(if (active) "Disconnect" else "Connect") }
                    }
                }
            }
        }
    }
}
''')

sub(root / 'build.gradle.kts', '    defaultConfig {', '''    externalNativeBuild {
        cmake { path = file("src/main/cpp/openvpn/CMakeLists.txt") }
    }

    defaultConfig {''')

manifest = root / 'src/main/AndroidManifest.xml'
sub(manifest, '</application>', '''    <activity android:name=".openvpn.OvpnActivity" android:exported="false" />
        <service
            android:name=".openvpn.OvpnService"
            android:exported="false"
            android:foregroundServiceType="specialUse"
            android:permission="android.permission.BIND_VPN_SERVICE">
            <intent-filter>
                <action android:name="android.net.VpnService" />
            </intent-filter>
            <property
                android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"
                android:value="vpn" />
        </service>
    </application>''')

drawer = J / 'ui/mobile/main/component/MainDrawer.kt'
sub(drawer, 'enum class MainDestination(@DrawableRes val iconRes: Int, @StringRes val labelRes: Int) {',
    'enum class MainDestination(@DrawableRes val iconRes: Int, @StringRes val labelRes: Int) {\n    OpenVpn(R.drawable.ic_routing_24dp, R.string.title_openvpn),')
sub(drawer, '    MainDestination.Subscriptions,\n', '    MainDestination.Subscriptions,\n    MainDestination.OpenVpn,\n')
sub(J / 'ui/mobile/main/MainActivity.kt', 'MainDestination.Subscriptions -> Intent(',
    'MainDestination.OpenVpn -> Intent(this, com.v2ray.ang.openvpn.OvpnActivity::class.java)\n            MainDestination.Subscriptions -> Intent(')
sub(root / 'src/main/res/values/strings.xml', '</resources>', '    <string name="title_openvpn">OpenVPN</string>\n</resources>')
print('OpenVPN added')
