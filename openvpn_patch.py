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
import android.os.Handler
import android.os.Looper
import android.os.Build
import android.os.ParcelFileDescriptor
import com.v2ray.ang.R
import com.v2ray.ang.core.LauncherManager
import com.v2ray.ang.ui.mobile.main.component.TunnelStatus
import kotlinx.coroutines.flow.MutableStateFlow
import java.net.InetAddress
import kotlin.concurrent.thread

// Called when V2Ray or WireGuard takes over
fun stopOpenVpn(context: android.content.Context) {
    if (OvpnService.running) {
        context.startService(Intent(context, OvpnService::class.java).setAction(OvpnService.ACTION_STOP))
    }
}

class OvpnService : VpnService() {
    companion object {
        const val ACTION_STOP = "com.v2ray.ang.openvpn.STOP"
        val state = MutableStateFlow("DISCONNECTED")
        val activeFile = MutableStateFlow("")

        @Volatile
        var running = false
    }

    private var builder: Builder? = null
    private val handler = Handler(Looper.getMainLooper())
    private var next: Intent? = null
    private var generation = 0

    @Volatile
    private var cancelled = false

    private external fun nativeConnect(config: String, user: String, pass: String)
    private external fun nativeStop()

    override fun onCreate() {
        super.onCreate()
        System.loadLibrary("karasuovpn")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP || intent?.getStringExtra("config") == null) {
            next = null
            state.value = "DISCONNECTED"
            if (running) {
                cancelled = true
                halt(generation)
            } else stopSelf()
            return START_NOT_STICKY
        }
        startForeground(7301, notification())
        if (running) {
            // switch servers: close this tunnel, then open the chosen one
            next = intent
            activeFile.value = intent.getStringExtra("file").orEmpty()
            state.value = "CONNECTING"
            halt(generation)
        } else connect(intent)
        return START_NOT_STICKY
    }

    // repeated because a stop that arrives before the native client exists is lost
    private fun halt(session: Int) {
        if (!running || session != generation) return
        cancelled = true
        nativeStop()
        handler.postDelayed({ halt(session) }, 500)
    }

    private fun connect(intent: Intent) {
        val session = ++generation
        running = true
        cancelled = false
        state.value = "CONNECTING"
        activeFile.value = intent.getStringExtra("file").orEmpty()
        LauncherManager.stopService(this) // only one VPN can be active
        com.v2ray.ang.ui.mobile.main.component.stopWireGuard(this)
        // short poll timeout so a second remote (TCP) is tried within the 10 seconds
        val config = intent.getStringExtra("config").orEmpty() + "\nserver-poll-timeout 4\n"
        val user = intent.getStringExtra("user").orEmpty()
        val pass = intent.getStringExtra("pass").orEmpty()
        var timedOut = false
        handler.postDelayed({
            if (session == generation && running && !cancelled && state.value != "CONNECTED") {
                timedOut = true
                halt(session)
            }
        }, 10_000)
        thread(name = "openvpn") {
            var crash: String? = null
            try {
                Thread.sleep(800) // let the previous tunnel close first
                if (!cancelled) nativeConnect(config, user, pass)
            } catch (e: Throwable) {
                crash = e.message
            }
            handler.post {
                running = false
                val following = next
                next = null
                if (following != null) {
                    connect(following)
                } else {
                    val failed = timedOut || (!cancelled && (crash != null || state.value == "CONNECTING" || state.value.startsWith("ERROR")))
                    if (failed) TunnelStatus.failed(this, "OpenVPN")
                    // keep the server's reason (for example AUTH_FAILED) visible on the page
                    if (!failed || !state.value.startsWith("ERROR")) state.value = "DISCONNECTED"
                    stopSelf()
                }
            }
        }
    }

    override fun onRevoke() {
        if (running) nativeStop()
    }

    private fun notification(): Notification {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("openvpn", "OpenVPN", NotificationManager.IMPORTANCE_LOW)
        )
        return Notification.Builder(this, "openvpn")
            .setSmallIcon(R.drawable.ic_stat_name)
            .setLargeIcon(android.graphics.Bitmap.createScaledBitmap(android.graphics.BitmapFactory.decodeResource(resources, R.drawable.karasu_logo), 192, 192, true))
            .setContentTitle("KarasuNet OpenVPN")
            .build()
    }

    // Called from native code
    fun onEvent(name: String, info: String, fatal: Boolean) {
        if (cancelled) return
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

write(J / 'openvpn/OvpnPage.kt', r'''
package com.v2ray.ang.openvpn

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Base64
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.ui.platform.LocalConfiguration
import com.v2ray.ang.ui.mobile.compose.crowCard
import com.v2ray.ang.ui.mobile.compose.glass
import com.v2ray.ang.ui.mobile.compose.karasuLight
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.zip.ZipInputStream

private const val LIMIT = 2 * 1024 * 1024
private var autoUpdated = false

private fun ping(file: File): String = try {
    val host = file.readLines().first { it.trim().startsWith("remote ") }.trim().split(Regex("\\s+"))[1]
    val process = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "2", host).redirectErrorStream(true).start()
    val output = process.inputStream.bufferedReader().readText()
    Regex("time=([0-9.]+)").find(output)?.let { "${it.groupValues[1].toFloat().toInt()} ms" } ?: "—"
} catch (e: Exception) {
    "—"
}

private fun InputStream.readLimited(): ByteArray {
    val out = ByteArrayOutputStream()
    val buffer = ByteArray(8192)
    while (true) {
        val n = read(buffer)
        if (n < 0) return out.toByteArray()
        require(out.size() + n <= LIMIT) { "File is too large" }
        out.write(buffer, 0, n)
    }
}

private const val BROWSER = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36"

private fun download(url: String, agent: String = "KarasuNet", accept: String = "*/*"): Pair<String, ByteArray> {
    val c = URL(url).openConnection() as HttpURLConnection
    c.connectTimeout = 15000
    c.readTimeout = 15000
    c.setRequestProperty("User-Agent", agent)
    c.setRequestProperty("Accept", accept)
    try {
        require(c.responseCode == 200) { "HTTP ${c.responseCode}" }
        val header = c.getHeaderField("Content-Disposition").orEmpty()
        val encoded = Regex("filename\\*=(?i:UTF-8)''([^;]+)").find(header)?.groupValues?.get(1)
        val name = encoded?.let { java.net.URLDecoder.decode(it.replace("+", "%2B"), "UTF-8") }
            ?: Regex("filename=\"?([^\";]+)").find(header)?.groupValues?.get(1)
            ?: c.url.path.substringAfterLast('/').ifEmpty { c.url.host }
        return name to c.inputStream.use { it.readLimited() }
    } finally {
        c.disconnect()
    }
}

// One card per server: splits joined configs, several "remote" lines and <connection> blocks
private fun split(name: String, text: String): List<Pair<String, String>> {
    val configs = mutableListOf(mutableListOf<String>())
    var block = false
    var seenClient = false
    for (line in text.lines()) {
        val t = line.trim()
        if (t.startsWith("</")) block = false else if (t.startsWith("<")) block = true
        if (!block && t == "client") {
            if (seenClient) configs.add(mutableListOf())
            seenClient = true
        }
        configs.last().add(line)
    }
    return configs.flatMap { lines ->
        val rest = mutableListOf<String>()
        val servers = mutableListOf<List<String>>()
        var at = -1
        var connection: MutableList<String>? = null
        var inside = false
        for (line in lines) {
            val t = line.trim()
            val open = connection
            if (open != null) {
                open.add(line)
                if (t == "</connection>") {
                    servers.add(open)
                    connection = null
                }
            } else if (t == "<connection>" || (!inside && t.startsWith("remote "))) {
                if (at < 0) at = rest.size
                if (t == "<connection>") connection = mutableListOf(line) else servers.add(listOf(line))
            } else {
                if (t.startsWith("</")) inside = false else if (t.startsWith("<")) inside = true
                if (t != "remote-random") rest.add(line)
            }
        }
        val hosts = servers.groupBy { server ->
            server.first { it.trim().startsWith("remote ") }.trim().split(Regex("\\s+"))[1]
        }
        if (hosts.size <= 1 && configs.size == 1) {
            listOf(name to lines.joinToString("\n"))
        } else {
            hosts.map { (host, group) ->
                val config = rest.toMutableList().apply { addAll(at, group.flatten()) }
                host to config.joinToString("\n")
            }
        }
    }.take(100)
}

// Accepts: one .ovpn, a zip of .ovpn files, a list of links, or any of these in base64
private fun parse(name: String, bytes: ByteArray, depth: Int = 0): List<Pair<String, String>> {
    if (bytes.size > 1 && bytes[0] == 'P'.code.toByte() && bytes[1] == 'K'.code.toByte()) {
        val found = mutableListOf<Pair<String, String>>()
        ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
            while (found.size < 100) {
                val entry = zip.nextEntry ?: break
                if (entry.name.endsWith(".ovpn", true)) {
                    found += entry.name.substringAfterLast('/') to zip.readLimited().decodeToString()
                }
            }
        }
        return found
    }
    val text = bytes.decodeToString().trim()
    val lines = text.lines().map { it.trim() }.filter { it.isNotEmpty() }
    if (lines.any { it.startsWith("remote ") }) return split(name, text)
    if (depth > 1) return emptyList()
    val links = lines.filter { it.startsWith("https://") || it.startsWith("http://") }
    if (links.isNotEmpty()) {
        return links.take(50).flatMap {
            val (n, b) = download(it)
            parse(n, b, depth + 1)
        }
    }
    val decoded = runCatching { Base64.decode(text, Base64.DEFAULT) }.getOrNull() ?: return emptyList()
    return parse(name, decoded, depth + 1)
}

private fun safe(name: String) = name.removeSuffix(".ovpn").replace(Regex("[^\\p{L}\\p{M}\\p{N} ._()+\u200c-]"), "_").take(40)

private fun unescape(text: String) = text.replace("&#39;", "'").replace("&quot;", "\"").replace("&amp;", "&").trim()

// Server names exactly as the panel page shows them, by host number
private fun panelNames(page: String): Map<Int, String> =
    Regex("<a\\b[^>]*?href=\"[^\"]*[?&]host=(\\d+)\"[^>]*>(.*?)</a>", RegexOption.DOT_MATCHES_ALL)
        .findAll(page).mapNotNull { link ->
            val name = Regex("class=\"cfg-n\"[^>]*>([^<]+)<").find(link.groupValues[2])?.groupValues?.get(1)
            name?.let { link.groupValues[1].toInt() to unescape(it) }
        }.toMap()

// "bytesLeft|bytesTotal|yyyy-MM-dd"; a field the page lacks stays empty
private fun usage(page: String): String {
    fun find(pattern: String) = Regex(pattern, RegexOption.DOT_MATCHES_ALL).find(page)?.groupValues?.get(1).orEmpty()
    val left = find("data-left=\"(\\d+)\"")
    val total = find("id=\"dataMeter\".*?data-bf=\"(\\d+)\"")
    val until = find("Valid until (\\d{4}-\\d{2}-\\d{2})")
    return "$left|$total|$until"
}

private fun remotes(config: String) = config.lines().map { it.trim() }.filter { it.startsWith("remote ") }

// Some panels send one server per link and list the others as "?host=N"
private fun fetchAll(url: String, info: (String) -> Unit = {}): List<Pair<String, String>> {
    val first = runCatching {
        val (name, bytes) = download(url)
        parse(name, bytes)
    }
    if ('?' in url || "/sub/" !in url) return first.getOrThrow()
    val page = runCatching { download(url, BROWSER, "text/html").second.decodeToString() }.getOrDefault("")
    info(usage(page))
    val names = panelNames(page)
    val listed = names.keys.toList().ifEmpty {
        Regex("[?&]host=(\\d+)").findAll(page).map { it.groupValues[1].toInt() }.distinct().take(60).toList()
    }
    val found = LinkedHashMap<String, Pair<String, String>>()
    var misses = 0
    for (id in listed.ifEmpty { (0..40).toList() }) {
        val more = runCatching {
            val (name, bytes) = download("$url?host=$id", BROWSER)
            parse(name, bytes)
        }.getOrDefault(emptyList())
        var added = false
        val title = names[id]
        more.forEachIndexed { i, profile ->
            // a server named on the panel page keeps its own card and that name
            val key = if (title != null) "$id/$i" else remotes(profile.second).joinToString()
            val named = if (title != null) title to profile.second else profile
            if (found.putIfAbsent(key, named) == null) added = true
        }
        misses = if (added) 0 else misses + 1
        if (listed.isEmpty() && misses >= if (found.isEmpty()) 8 else 5) break
    }
    val all = found.values.toList()
    val normal = first.getOrDefault(emptyList())
    if (names.isNotEmpty() && all.isNotEmpty()) return all
    if (all.size <= normal.size) return first.getOrThrow()
    // if the panel gives every file the same name, show the server address instead
    return if (all.map { it.first }.distinct().size < all.size) {
        all.map { (name, config) -> (remotes(config).firstOrNull()?.split(Regex("\\s+"))?.getOrNull(1) ?: name) to config }
    } else all
}

// Old servers are replaced only after the new ones were downloaded successfully
private fun save(dir: File, group: String, profiles: List<Pair<String, String>>) {
    require(profiles.isNotEmpty()) { "No OpenVPN config found" }
    dir.listFiles()?.filter { it.name.startsWith("${group}__") }?.forEach { it.delete() }
    profiles.forEachIndexed { i, (name, config) -> File(dir, "${group}__${safe(name)}~$i.ovpn").writeText(config) }
}

private val FLAGS = listOf("azar" to "AZ", "germany" to "DE", "sweden" to "SE", "netherlands" to "NL", "usa" to "US", "united states" to "US", "türkiye" to "TR", "turkiye" to "TR", "turkey" to "TR", "france" to "FR", "united kingdom" to "GB", "england" to "GB", "finland" to "FI", "switzerland" to "CH", "austria" to "AT", "italy" to "IT", "spain" to "ES", "poland" to "PL", "canada" to "CA", "japan" to "JP", "singapore" to "SG", "emirates" to "AE", "russia" to "RU", "armenia" to "AM", "albania" to "AL", "luxembourg" to "LU")

// Flag from the country name in the server's title; a globe when there is none
private fun flag(name: String): String {
    val code = FLAGS.firstOrNull { name.lowercase(java.util.Locale.ROOT).contains(it.first) }?.second ?: return "🌐"
    return code.map { String(Character.toChars(0x1F1E6 + (it - 'A'))) }.joinToString("")
}

private fun groupOf(url: String) = "sub" + url.hashCode().toUInt()
private fun title(file: File) = file.name.substringAfter("__").substringBeforeLast('~')

@Composable
private fun UsageCard(info: String, fa: Boolean) {
    val parts = info.split('|')
    if (parts.size < 3) return
    val left = parts[0].toLongOrNull()
    val total = parts[1].toLongOrNull()
    val end = runCatching { java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US).parse(parts[2])?.time }.getOrNull()
    if (left == null && end == null) return
    fun gb(bytes: Long) = String.format(java.util.Locale.US, "%.1f GB", bytes / 1073741824.0)
    Column(Modifier.fillMaxWidth().padding(top = 8.dp).glass(RoundedCornerShape(24.dp)).padding(18.dp)) {
        Row(Modifier.fillMaxWidth()) {
            Column(Modifier.weight(1f)) {
                Text(if (fa) "حجم باقی‌مانده" else "Data left", style = MaterialTheme.typography.bodySmall)
                Text(left?.let { gb(it) } ?: "—", style = MaterialTheme.typography.headlineSmall)
            }
            Column(horizontalAlignment = Alignment.End) {
                Text(if (fa) "زمان باقی‌مانده" else "Time left", style = MaterialTheme.typography.bodySmall)
                val days = end?.let { ((it - System.currentTimeMillis()) / 86_400_000L).coerceAtLeast(0) }
                Text(days?.let { if (fa) "$it روز" else "$it days" } ?: "—", style = MaterialTheme.typography.headlineSmall)
            }
        }
        if (left != null && total != null && total > 0) {
            val used = (total - left).coerceAtLeast(0)
            LinearProgressIndicator(
                progress = { (used.toFloat() / total).coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
                color = Color(0xFFD7192A)
            )
            Text((if (fa) "مصرف‌شده: " else "Used: ") + gb(used) + " / " + gb(total), style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
internal fun OvpnPage(bottom: Dp) {
    val context = LocalContext.current
    val fa = LocalConfiguration.current.locales[0].language == "fa"
    val dir = remember { File(context.filesDir, "ovpn").apply { mkdirs() } }
    val prefs = remember { context.getSharedPreferences("openvpn", Context.MODE_PRIVATE) }
    fun list() = dir.listFiles().orEmpty().sortedWith(
        compareBy<File>({ it.name.substringBefore("__") }, { it.name.substringAfterLast('~').removeSuffix(".ovpn").toIntOrNull() ?: 0 })
    )
    fun links() = prefs.getStringSet("subs", emptySet()).orEmpty().toList().sorted()

    var files by remember { mutableStateOf(list()) }
    var subs by remember { mutableStateOf(links()) }
    var link by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var user by remember { mutableStateOf(prefs.getString("user", "").orEmpty()) }
    var pass by remember { mutableStateOf("") }
    var pending by remember { mutableStateOf<File?>(null) }
    val pings = remember { mutableStateMapOf<String, String>() }
    val state by OvpnService.state.collectAsState()
    val activeFile by OvpnService.activeFile.collectAsState()
    val scope = rememberCoroutineScope()
    val active = state == "CONNECTED" || state == "CONNECTING" || state == "RECONNECTING"
    val red = ButtonDefaults.textButtonColors(contentColor = if (karasuLight) Color(0xFFB3121F) else Color.White)

    fun update(urls: List<String>) {
        if (busy) return
        busy = true
        error = ""
        scope.launch {
            val errors = withContext(Dispatchers.IO) {
                urls.mapNotNull { url ->
                    runCatching {
                        save(dir, groupOf(url), fetchAll(url) { prefs.edit().putString("info:$url", it).apply() })
                        val time = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date())
                        prefs.edit().putString("time:$url", time).apply()
                    }.exceptionOrNull()?.message
                }
            }
            files = list()
            error = errors.firstOrNull().orEmpty()
            busy = false
        }
    }

    fun start(file: File) {
        prefs.edit().putString("user", user).apply()
        context.startForegroundService(
            Intent(context, OvpnService::class.java)
                .putExtra("config", file.readText())
                .putExtra("file", file.name)
                .putExtra("user", user)
                .putExtra("pass", pass)
        )
    }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) pending?.let { f -> start(f) }
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            error = runCatching {
                val bytes = context.contentResolver.openInputStream(uri)!!.use { it.readLimited() }
                save(dir, "file" + System.currentTimeMillis(), parse("Imported", bytes))
                files = list()
                ""
            }.getOrElse { it.message.orEmpty() }
        }
    }
    LaunchedEffect(Unit) {
        if (!autoUpdated && subs.isNotEmpty()) {
            autoUpdated = true
            update(subs)
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 12.dp, end = 12.dp, top = 6.dp, bottom = bottom + 8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        item {
            Button(
                onClick = { picker.launch(arrayOf("*/*")) },
                modifier = Modifier.fillMaxWidth().height(40.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFD7192A), contentColor = Color.White)
            ) { Text(if (fa) "افزودن فایل ‎.ovpn" else "Add .ovpn file") }
            subs.forEach { url -> UsageCard(prefs.getString("info:$url", "").orEmpty(), fa) }
            if (state.startsWith("ERROR")) Text(state, color = MaterialTheme.colorScheme.error)
            Column(Modifier.fillMaxWidth().padding(top = 8.dp).glass(RoundedCornerShape(24.dp)).padding(14.dp)) {
                if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
                if (busy) Text(if (fa) "در حال دریافت…" else "Updating…")
                subs.forEach { url ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(URL(url).host, Modifier.weight(1f), maxLines = 1)
                        TextButton(enabled = !busy, onClick = { update(listOf(url)) }) { Text(if (fa) "آپدیت" else "Update") }
                        TextButton(enabled = !busy, onClick = {
                            dir.listFiles()?.filter { it.name.startsWith("${groupOf(url)}__") }?.forEach { it.delete() }
                            prefs.edit().putStringSet("subs", subs.toSet() - url).remove("time:$url").remove("info:$url").apply()
                            subs = links()
                            files = list()
                        }) { Text(if (fa) "حذف" else "Delete") }
                    }
                    prefs.getString("time:$url", null)?.let {
                        Text((if (fa) "آخرین آپدیت: " else "Updated: ") + it, style = MaterialTheme.typography.bodySmall)
                    }
                }
                OutlinedTextField(
                    value = link, onValueChange = { link = it }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                    label = { Text(if (fa) "افزودن لینک ساب" else "Add subscription link") }
                )
                TextButton(enabled = !busy && link.isNotBlank(), modifier = Modifier.align(Alignment.End), onClick = {
                    val url = link.trim()
                    // saved before downloading, like WireGuard, so a failed link can be retried
                    if (url.startsWith("http://") || url.startsWith("https://")) {
                        prefs.edit().putStringSet("subs", links().toSet() + url).apply()
                        subs = links()
                        link = ""
                        update(listOf(url))
                    } else error = if (fa) "لینک باید با http شروع شود" else "The link must start with http"
                }) { Text(if (busy) "…" else if (fa) "ذخیره و دریافت" else "Save") }
            }
            if (files.any { it.readText().contains("auth-user-pass") }) {
                Column(Modifier.fillMaxWidth().padding(top = 8.dp).glass(RoundedCornerShape(24.dp)).padding(14.dp)) {
                    OutlinedTextField(user, { user = it }, Modifier.fillMaxWidth(), label = { Text(if (fa) "نام کاربری" else "Username") }, singleLine = true)
                    OutlinedTextField(
                        pass, { pass = it }, Modifier.fillMaxWidth(), label = { Text(if (fa) "رمز" else "Password") },
                        singleLine = true, visualTransformation = PasswordVisualTransformation()
                    )
                }
            }
        }
        items(files, key = { it.name }) { file ->
            val on = active && activeFile == file.name
            Row(
                Modifier.fillMaxWidth().glass(RoundedCornerShape(24.dp)).crowCard().padding(horizontal = 16.dp, vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text(flag(title(file)) + " " + title(file), maxLines = 1)
                    TextButton(colors = red, contentPadding = PaddingValues(0.dp), onClick = {
                        pings[file.name] = "…"
                        scope.launch { pings[file.name] = withContext(Dispatchers.IO) { ping(file) } }
                    }) { Text(pings[file.name] ?: if (fa) "پینگ" else "Ping") }
                }
                TextButton(colors = red, onClick = {
                    if (on) context.startService(Intent(context, OvpnService::class.java).setAction(OvpnService.ACTION_STOP))
                    file.delete()
                    files = list()
                }) { Text(if (fa) "حذف" else "Delete") }
                Switch(checked = on, onCheckedChange = { up ->
                    if (up) {
                        val ask = VpnService.prepare(context)
                        if (ask != null) {
                            pending = file
                            permission.launch(ask)
                        } else start(file)
                    } else context.startService(Intent(context, OvpnService::class.java).setAction(OvpnService.ACTION_STOP))
                })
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
sub(manifest, '</application>', '''        <service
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

# OpenVPN is a tab inside the main screen, like WireGuard
main = J / 'ui/mobile/main/component'
pager = main / 'MainServerPager.kt'
sub(pager, 'listOf("V2Ray", "WireGuard").forEachIndexed', 'listOf("V2Ray", "WireGuard", "OpenVPN").forEachIndexed')
sub(main / 'MainScreen.kt', 'if (serverType == 1) {', """if (serverType == 2) {
                            com.v2ray.ang.openvpn.OvpnPage(bottomBarHeight)
                        } else if (serverType == 1) {""")
bar = main / 'MainBottomBar.kt'
sub(bar, 'val wireGuard = serverType == 1', 'val wireGuard = serverType != 0')
sub(bar, 'if (wireGuard) TunnelStatus.label("WireGuard", wgState, fa)',
    'if (wireGuard) TunnelStatus.label(if (serverType == 2) "OpenVPN" else "WireGuard", if (serverType == 2) ovpnState else wgState, fa)')
sub(bar, '    val wireGuard = serverType != 0', '    val ovpnState = com.v2ray.ang.openvpn.OvpnService.state.collectAsState().value\n    val wireGuard = serverType != 0')
# WireGuard and V2Ray switch OpenVPN off when they start
sub(J / 'ui/mobile/main/component/WireGuardPage.kt', '        if (up) {\n            val config', '        if (up) {\n            com.v2ray.ang.openvpn.stopOpenVpn(c)\n            val config')
sub(J / 'core/LauncherManager.kt', 'private fun startContextService(context: Context) {\n',
    'private fun startContextService(context: Context) {\n        com.v2ray.ang.openvpn.stopOpenVpn(context)\n')
print('OpenVPN added')

# New add-subscription UI for WireGuard and OpenVPN
write(J / 'openvpn/SubUi.kt', r'''
package com.v2ray.ang.openvpn

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.v2ray.ang.ui.mobile.compose.*

private val Crimson = Color(0xFFD7192A)

@Composable
private fun RoundAction(delete: Boolean, label: String, enabled: Boolean, onClick: () -> Unit) {
    val color = LocalContentColor.current.copy(alpha = if (enabled) 1f else 0.4f)
    Box(
        Modifier.padding(start = 8.dp).size(44.dp).clip(CircleShape).background(Crimson.copy(alpha = 0.10f))
            .clickable(enabled = enabled, onClick = onClick).semantics { contentDescription = label },
        contentAlignment = Alignment.Center
    ) {
        Canvas(Modifier.size(22.dp)) {
            val u = size.width / 24f
            fun line(x1: Float, y1: Float, x2: Float, y2: Float) =
                drawLine(color, Offset(x1 * u, y1 * u), Offset(x2 * u, y2 * u), 2.4f * u, StrokeCap.Round)
            if (delete) {
                line(5f, 5f, 19f, 19f)
                line(19f, 5f, 5f, 19f)
            } else {
                drawArc(color, 0f, 312f, false, Offset(3f * u, 3f * u), Size(18f * u, 18f * u),
                    style = Stroke(2.4f * u, cap = StrokeCap.Round))
                line(21f, 3.5f, 21f, 9f)
                line(21f, 9f, 15.5f, 9f)
            }
        }
    }
}

// header is the subscription-userinfo value: total, upload, download, expire
@Composable
internal fun SubCard(
    name: String, note: String, header: String, fa: Boolean, busy: Boolean,
    onUpdate: () -> Unit, onDelete: () -> Unit, extra: @Composable () -> Unit = {}
) {
    val v = header.split(';').mapNotNull {
        val p = it.split('=')
        if (p.size == 2) p[1].trim().toDoubleOrNull()?.let { n -> p[0].trim().lowercase() to n } else null
    }.toMap()
    val total = v["total"] ?: 0.0
    val used = (v["upload"] ?: 0.0) + (v["download"] ?: 0.0)
    val remain = v["left"] ?: if (total > 0) (total - used).coerceAtLeast(0.0) else null
    val expire = v["expire"] ?: 0.0
    fun gb(b: Double) = String.format(java.util.Locale.US, "%.1f GB", b / 1073741824.0)
    Column(
        Modifier.fillMaxWidth().padding(bottom = 8.dp).glass(RoundedCornerShape(22.dp)).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(if (fa) "حجم باقی‌مانده" else "Data left", style = MaterialTheme.typography.bodySmall)
                Text(
                    if (remain != null) gb(remain)
                    else if (v["total"] == 0.0) (if (fa) "نامحدود" else "Unlimited")
                    else "—",
                    style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold, maxLines = 1
                )
                if (note.isNotBlank()) Text(note, style = MaterialTheme.typography.bodySmall)
            }
            RoundAction(false, if (fa) "آپدیت" else "Update", !busy, onUpdate)
            RoundAction(true, if (fa) "حذف" else "Delete", !busy, onDelete)
        }
        if (total > 0) LinearProgressIndicator(
            progress = { (1 - (remain ?: total) / total).toFloat().coerceIn(0f, 1f) },
            modifier = Modifier.fillMaxWidth(), color = Crimson, gapSize = 0.dp, drawStopIndicator = {}
        )
        if (v.isNotEmpty()) Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text(
                if (total <= 0) "" else (if (fa) "مصرف‌شده: " else "Used: ") + gb(if (remain != null) (total - remain).coerceAtLeast(0.0) else used) + " / " + gb(total),
                style = MaterialTheme.typography.bodySmall
            )
            val days = kotlin.math.ceil((expire - System.currentTimeMillis() / 1000.0) / 86400).toInt().coerceAtLeast(0)
            Text(
                if (v["expire"] == null) (if (fa) "زمان: —" else "Time: —")
                else if (expire <= 0) (if (fa) "زمان نامحدود" else "No expiry")
                else if (fa) "$days روز مانده" else "$days days left",
                style = MaterialTheme.typography.bodySmall
            )
        }
        extra()
    }
}

@Composable
internal fun GroupChips(groups: List<Triple<String, String, Int>>, selected: String, onPick: (String) -> Unit) {
    if (groups.isEmpty()) return
    val tab: @Composable (Triple<String, String, Int>, Modifier) -> Unit = { (key, name, count), modifier ->
        val on = key == selected
        Row(
            modifier.height(44.dp).clip(CircleShape)
                .background(if (on) Crimson.copy(alpha = 0.14f) else Color.Transparent)
                .clickable { onPick(key) }.padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            Text(
                name, Modifier.weight(1f, fill = false), maxLines = 1, overflow = TextOverflow.Ellipsis,
                color = if (on) Crimson else MaterialTheme.colorScheme.onSurface,
                fontWeight = if (on) FontWeight.Bold else FontWeight.Normal, fontSize = 14.sp
            )
            Text(
                "$count",
                Modifier.padding(start = 6.dp).clip(CircleShape).background(if (on) Crimson else Color.Gray)
                    .padding(horizontal = 8.dp, vertical = 1.dp),
                color = Color.White, fontSize = 12.sp
            )
        }
    }
    val bar = Modifier.fillMaxWidth().padding(bottom = 10.dp).shadow(3.dp, CircleShape)
        .background(if (karasuLight) Color.White else Color(0xFF1B171D), CircleShape).padding(4.dp)
    if (groups.size <= 2) Row(bar) { groups.forEach { tab(it, Modifier.weight(1f)) } }
    else Row(bar.horizontalScroll(rememberScrollState())) { groups.forEach { tab(it, Modifier.width(170.dp)) } }
}

@Composable
internal fun AddButton(fa: Boolean, modifier: Modifier, onClick: () -> Unit) {
    Button(
        onClick = onClick, modifier = modifier.fillMaxWidth().padding(horizontal = 12.dp).height(54.dp),
        shape = CircleShape,
        colors = ButtonDefaults.buttonColors(containerColor = Crimson, contentColor = Color.White)
    ) { Text(if (fa) "+ افزودن ساب یا فایل" else "+ Add subscription or file", fontWeight = FontWeight.Bold) }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun AddSheet(
    title: String, ext: String, fa: Boolean, busy: Boolean,
    onClose: () -> Unit, onFile: () -> Unit, onLink: (String) -> Unit
) {
    var link by remember { mutableStateOf("") }
    var bad by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    ModalBottomSheet(
        onDismissRequest = onClose,
        containerColor = if (karasuLight) Color(0xFFFFF5F5) else Color(0xFF1B171D),
        contentColor = MaterialTheme.colorScheme.onSurface
    ) {
        Column(
            Modifier.fillMaxWidth().padding(start = 20.dp, end = 20.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(title, style = MaterialTheme.typography.titleLarge)
            OutlinedTextField(
                value = link, onValueChange = { link = it; bad = false }, singleLine = true, isError = bad,
                modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp),
                label = { Text(if (fa) "لینک ساب" else "Subscription link") }
            )
            if (bad) Text(if (fa) "لینک باید با http شروع شود" else "The link must start with http", color = MaterialTheme.colorScheme.error)
            FilledTonalButton(
                onClick = { link = clipboard.getText()?.text?.trim().orEmpty(); bad = false },
                modifier = Modifier.fillMaxWidth().height(44.dp)
            ) { Text(if (fa) "جای‌گذاری از کلیپ‌بورد" else "Paste from clipboard") }
            Button(
                enabled = !busy && link.isNotBlank(), modifier = Modifier.fillMaxWidth().height(54.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Crimson, contentColor = Color.White),
                onClick = {
                    val url = link.trim()
                    if (url.startsWith("http://") || url.startsWith("https://")) {
                        onLink(url)
                        onClose()
                    } else bad = true
                }
            ) { Text(if (busy) (if (fa) "در حال دریافت…" else "Updating…") else if (fa) "ذخیره و دریافت" else "Save and download") }
            OutlinedButton(
                onClick = { onClose(); onFile() },
                modifier = Modifier.fillMaxWidth().height(54.dp), shape = RoundedCornerShape(16.dp)
            ) { Text(if (fa) "انتخاب فایل ‎$ext" else "Choose a $ext file") }
        }
    }
}
''')

# Wraps a page's list in a Box with the pinned Add button, and swaps the list header
def redesign(path, page, items_line, header):
    s = path.read_text(encoding='utf-8')
    start = s.index('internal fun ' + page + '(')
    end = s.index('\n}\n', start)
    body = s[start:end]
    a = body.index('        item {\n')
    z = body.index('        ' + items_line)
    body = body[:a] + header + body[z:]
    old = '    LazyColumn(\n        modifier = Modifier.fillMaxSize(),\n'
    assert body.count(old) == 1, page
    body = body.replace(old, '''    var adding by remember { mutableStateOf(false) }
    val listState = androidx.compose.foundation.lazy.rememberLazyListState()
    val listScope = rememberCoroutineScope()
    androidx.compose.foundation.layout.Box(Modifier.fillMaxSize()) {
    LazyColumn(
        state = listState,
        modifier = Modifier.fillMaxSize(),
''')
    assert 'bottom = bottom + 8.dp)' in body, page
    body = body.replace('bottom = bottom + 8.dp)', 'bottom = bottom + 70.dp)')
    body += '''
    com.v2ray.ang.openvpn.AddButton(fa, Modifier.align(Alignment.BottomCenter).padding(bottom = bottom + 8.dp)) {
        listScope.launch { listState.scrollToItem(0); adding = true }
    }
    }'''
    path.write_text(s[:start] + body + s[end:], encoding='utf-8')

wg = J / 'ui/mobile/main/component/WireGuardPage.kt'
redesign(wg, 'WireGuardPage', 'items(list', '''        item {
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            SubscriptionBox(fa, subsState, group, loose, { pick(it) }, adding, { adding = false }, { pick(-1); picker.launch(arrayOf("*/*")) }) { list = files(context) }
        }
''')
s = wg.read_text(encoding='utf-8')
assert s.count('        items(list, key') == 1
s = s.replace('        items(list, key', '        items(shown, key')
old = '    var adding by remember { mutableStateOf(false) }\n'
assert s.count(old) == 1
s = s.replace(old, old + '''    val subsState = remember { mutableStateOf(loadSubs(context)) }
    var groupPick by remember { mutableIntStateOf(subPrefs(context).getInt("group", -1)) }
    fun pick(g: Int) { groupPick = g; subPrefs(context).edit().putInt("group", g).apply() }
    val ids = subsState.value.map { it.getInt("id") }
    val loose = list.filter { f -> ids.none { f.name.startsWith("s${it}_") } }
    val keys = if (loose.isEmpty()) ids else ids + -1
    val group = if (groupPick in keys) groupPick else keys.firstOrNull() ?: -1
    val shown = if (group == -1) loose else list.filter { it.name.startsWith("s${group}_") }
''')
a = s.index('private fun SubscriptionBox(')
z = s.index('\n}\n', a) + 3
box = s[a:z]
box = box.replace('private fun SubscriptionBox(fa: Boolean, onUpdated: () -> Unit) {',
    'private fun SubscriptionBox(fa: Boolean, subsState: androidx.compose.runtime.MutableState<List<org.json.JSONObject>>, group: Int, loose: List<File>, onPick: (Int) -> Unit, adding: Boolean, onClose: () -> Unit, onFile: () -> Unit, onUpdated: () -> Unit) {')
old = '    var subs by remember { mutableStateOf(loadSubs(context)) }\n'
assert old in box
box = box.replace(old, '    var subs by subsState\n')
box = box.replace('    var url by remember { mutableStateOf("") }\n', '')
save = 'subs = subs.sortedBy { it.getInt("id") }\n'
assert save in box
box = box.replace(save, save + '                    sub.put("time", java.text.SimpleDateFormat("HH:mm", java.util.Locale.US).format(java.util.Date()))\n')
ui = box.index('    subs.forEach { WgUsageCard(') if '    subs.forEach { WgUsageCard(' in box else box.index('    Column(Modifier.fillMaxWidth().padding(top = 8.dp).glass(')
box = box[:ui] + '''    val names = subs.mapIndexed { i, sub ->
        val name = sub.getString("name")
        val before = subs.take(i).count { it.getString("name") == name }
        sub.getInt("id") to if (before == 0) name else "$name ${before + 1}"
    }.toMap()
    val all = files(context)
    val chips = subs.map { sub ->
        val id = sub.getInt("id")
        Triple(id.toString(), names[id].orEmpty(), all.count { it.name.startsWith("s${id}_") })
    } + if (loose.isEmpty()) emptyList<Triple<String, String, Int>>()
        else listOf(Triple("-1", if (fa) "فایل‌ها" else "Files", loose.size))
    com.v2ray.ang.openvpn.GroupChips(chips, group.toString()) { onPick(it.toInt()) }
    subs.filter { it.getInt("id") == group }.forEach { sub ->
        val time = sub.optString("time")
        val note = listOf(if (time.isEmpty()) "" else (if (fa) "آپدیت: " else "Updated: ") + time, sub.optString("info"))
            .filter { it.isNotBlank() }.joinToString("\\n")
        com.v2ray.ang.openvpn.SubCard(names[sub.getInt("id")].orEmpty(), note, sub.optString("usage"), fa, busy,
            onUpdate = { refresh(listOf(sub)) },
            onDelete = {
                removeFiles(context, sub.getInt("id"))
                subs = subs.filter { it !== sub }
                saveSubs(context, subs)
                onUpdated()
            })
    }
    if (busy) Text(if (fa) "در حال دریافت…" else "Updating…")
    if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
    if (adding) com.v2ray.ang.openvpn.AddSheet(
        if (fa) "افزودن به WireGuard" else "Add to WireGuard", ".conf", fa, busy, onClose, onFile
    ) { link ->
        val old = subs.firstOrNull { it.getString("url") == link }
        val sub = old ?: newSub((subs.maxOfOrNull { it.getInt("id") } ?: 0) + 1, link)
        if (old == null) {
            subs = subs + sub
            saveSubs(context, subs)
        }
        onPick(sub.getInt("id"))
        refresh(listOf(sub))
    }
}
'''
wg.write_text(s[:a] + box + s[z:], encoding='utf-8')

redesign(J / 'openvpn/OvpnPage.kt', 'OvpnPage', 'items(files', '''        item {
            var showLogin by remember { mutableStateOf(false) }
            val needsLogin = files.any { it.readText().contains("auth-user-pass") }
            val login: @Composable () -> Unit = {
                if (needsLogin) Column {
                    TextButton(onClick = { showLogin = !showLogin }, modifier = Modifier.fillMaxWidth()) {
                        Text((if (fa) "نام کاربری و رمز " else "Username and password ") + if (showLogin) "▲" else "▼")
                    }
                    if (showLogin) {
                        OutlinedTextField(user, { user = it }, Modifier.fillMaxWidth(), label = { Text(if (fa) "نام کاربری" else "Username") }, singleLine = true)
                        OutlinedTextField(
                            pass, { pass = it }, Modifier.fillMaxWidth(), label = { Text(if (fa) "رمز" else "Password") },
                            singleLine = true, visualTransformation = PasswordVisualTransformation()
                        )
                    }
                }
            }
            if (state.startsWith("ERROR")) Text(state, color = MaterialTheme.colorScheme.error)
            val names = subs.mapIndexed { i, url ->
                val host = URL(url).host
                val before = subs.take(i).count { URL(it).host == host }
                url to if (before == 0) host else "$host ${before + 1}"
            }.toMap()
            val chips = subs.map { url ->
                Triple(url, names[url].orEmpty(), files.count { it.name.startsWith(groupOf(url) + "__") })
            } + if (loose.isEmpty()) emptyList<Triple<String, String, Int>>()
                else listOf(Triple("", if (fa) "فایل‌ها" else "Files", loose.size))
            GroupChips(chips, group) { pick(it) }
            subs.filter { it == group }.forEach { url ->
                val time = prefs.getString("time:$url", null)
                SubCard(names[url].orEmpty(), if (time == null) "" else (if (fa) "آپدیت: " else "Updated: ") + time,
                    panelHeader(prefs.getString("info:$url", "").orEmpty()), fa, busy,
                    onUpdate = { update(listOf(url)) },
                    onDelete = {
                        dir.listFiles()?.filter { it.name.startsWith("${groupOf(url)}__") }?.forEach { it.delete() }
                        prefs.edit().putStringSet("subs", subs.toSet() - url).remove("time:$url").remove("info:$url").apply()
                        subs = links()
                        files = list()
                    },
                    extra = login)
            }
            if (group.isEmpty()) login()
            if (busy) Text(if (fa) "در حال دریافت…" else "Updating…")
            if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
            if (adding) AddSheet(
                if (fa) "افزودن به OpenVPN" else "Add to OpenVPN", ".ovpn", fa, busy,
                { adding = false }, { pick(""); picker.launch(arrayOf("*/*")) }
            ) { url ->
                prefs.edit().putStringSet("subs", links().toSet() + url).apply()
                subs = links()
                pick(url)
                update(listOf(url))
            }
        }
''')
ovp = J / 'openvpn/OvpnPage.kt'
s = ovp.read_text(encoding='utf-8')
assert s.count('        items(files, key') == 1
s = s.replace('        items(files, key', '        items(shown, key')
old = '    var adding by remember { mutableStateOf(false) }\n'
assert s.count(old) == 1
s = s.replace(old, old + '''    var groupPick by remember { mutableStateOf(prefs.getString("group", "").orEmpty()) }
    fun pick(g: String) { groupPick = g; prefs.edit().putString("group", g).apply() }
    val loose = files.filter { f -> subs.none { f.name.startsWith(groupOf(it) + "__") } }
    val keys = if (loose.isEmpty()) subs else subs + ""
    val group = if (groupPick in keys) groupPick else keys.firstOrNull().orEmpty()
    val shown = if (group.isEmpty()) loose else files.filter { it.name.startsWith(groupOf(group) + "__") }
''')
s += '''
// The panel page gives "left|total|yyyy-MM-dd"; SubCard reads key=value pairs
private fun panelHeader(info: String): String {
    val p = info.split('|')
    if (p.size < 3) return ""
    val end = runCatching { java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US).parse(p[2])?.time?.div(1000) }.getOrNull()
    return listOfNotNull(
        p[0].toLongOrNull()?.let { "left=$it" },
        p[1].toLongOrNull()?.let { "total=$it" },
        end?.let { "expire=$it" }
    ).joinToString(";")
}
'''
ovp.write_text(s, encoding='utf-8')
print('new subscription UI added')

# The notification bird spans x 8..196 and y 4..106 of a 200x200 canvas: move it to the middle
for name in ('ic_stat_name', 'ic_stat_proxy', 'ic_stat_direct'):
    p = root / 'src/main/res/drawable' / (name + '.xml')
    s = p.read_text(encoding='utf-8')
    assert '<path ' in s and '"/>\n</vector>' in s, name
    s = s.replace('<path ', '<group android:translateX="-2" android:translateY="45">\n    <path ', 1)
    p.write_text(s.replace('"/>\n</vector>', '"/>\n    </group>\n</vector>'), encoding='utf-8')
print('notification bird centred')
