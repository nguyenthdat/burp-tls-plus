package burp

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.HttpService
import burp.api.montoya.proxy.http.InterceptedRequest
import burp.api.montoya.proxy.http.ProxyRequestHandler
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction
import burp.api.montoya.ui.menu.BasicMenuItem
import burp.api.montoya.ui.menu.Menu
import kotlinx.coroutines.runBlocking
import uniffi.tlsplus.InterceptProxy
import uniffi.tlsplus.TlsPlusException
import uniffi.tlsplus.startServer
import uniffi.tlsplus.stopServer
import java.net.URI
import java.nio.charset.StandardCharsets
import java.util.ArrayList
import javax.swing.SwingUtilities

@Suppress("unused")
class Extension : BurpExtension {
    private lateinit var api: MontoyaApi
    private lateinit var settings: Settings
    private lateinit var settingsPanel: SettingsPanel
    private var interceptProxy: InterceptProxy? = null

    override fun initialize(api: MontoyaApi?) {
        if (api == null) {
            return
        }
        this.api = api
        this.settings = Settings(api)
        val ui = api.userInterface()
        this.settingsPanel = SettingsPanel(settings, ui)
        api.extension()?.setName(NAME)
        api.logging().logToOutput("Loaded $NAME v$VERSION")
        api.extension().registerUnloadingHandler {
            interceptProxy?.let { proxy ->
                try {
                    runBlocking { proxy.stop() }
                } catch (ex: TlsPlusException) {
                    api.logging().logToError("Failed to stop intercept proxy: ${ex.message ?: ex}")
                } catch (ex: Exception) {
                    api.logging().logToError("Unexpected intercept proxy stop error: $ex")
                } finally {
                    proxy.destroy()
                    interceptProxy = null
                }
            }

            try {
                runBlocking { stopServer() }
            } catch (ex: TlsPlusException) {
                api.logging().logToError("Failed to stop spoof server: ${ex.message ?: ex}")
            } catch (ex: Exception) {
                api.logging().logToError("Unexpected spoof server stop error: $ex")
            }
        }

        ui.registerSettingsPanel(settingsPanel)
        ui.menuBar().registerMenu(
            Menu.menu(NAME)
                .withMenuItems(
                    BasicMenuItem.basicMenuItem("Open Settings…")
                        .withAction { openSettingsWindow() }
                )
        )

        api.proxy().registerRequestHandler(object : ProxyRequestHandler {
            override fun handleRequestToBeSent(interceptedRequest: InterceptedRequest?): ProxyRequestToBeSentAction? {
                return processHttpRequest(interceptedRequest!!)
            }

            override fun handleRequestReceived(interceptedRequest: InterceptedRequest?): ProxyRequestReceivedAction? {
                return ProxyRequestReceivedAction.continueWith(interceptedRequest)
            }
        })

        Thread {
            try {
                val spoofAddr = settings.spoofProxyAddress
                runBlocking { startServer(spoofAddr) }
                api.logging().logToOutput("Spoof server listening on $spoofAddr")
            } catch (ex: TlsPlusException) {
                val message = ex.message ?: ex.toString()
                api.logging().logToError("Failed to start spoof server: $message")
                val graceful = message.contains("already running", ignoreCase = true) ||
                    message.contains("address already in use", ignoreCase = true)
                if (!graceful) {
                    api.extension()?.unload()
                }
            } catch (ex: Exception) {
                api.logging().logToError("Unexpected spoof server error: $ex")
                api.extension()?.unload()
            }
        }.start()

        Thread {
            try {
                val interceptAddr = settings.interceptProxyAddress
                val burpAddr = settings.burpProxyAddress
                val proxy = runBlocking { InterceptProxy.start(interceptAddr, burpAddr) }
                interceptProxy = proxy
                api.logging().logToOutput("Intercept proxy listening on $interceptAddr")
            } catch (ex: TlsPlusException) {
                val message = ex.message ?: ex.toString()
                api.logging().logToError("Failed to start intercept proxy: $message")
                val graceful = message.contains("Server stopped", ignoreCase = true) ||
                    message.contains("address already in use", ignoreCase = true)
                if (!graceful) {
                    api.extension()?.unload()
                }
            } catch (ex: Exception) {
                api.logging().logToError("Unexpected intercept proxy error: $ex")
                api.extension()?.unload()
            }
        }.start()
    }

    private fun processHttpRequest(request: InterceptedRequest): ProxyRequestToBeSentAction? {
        try {
            val requestURI = URI(request.url())
            if (requestURI.host.equals("tlsplus-error") || requestURI.host.equals("awesome-tls-error")) {
                throw Error(String(request.body().bytes, StandardCharsets.UTF_8))
            }
            val headerOrder = ArrayList<String>(request.headers().size)
            for (i in request.headers().indices) {
                headerOrder.add(request.headers()[i].name())
            }
            val interceptedClientHello = if (settings.useInterceptedFingerprint) {
                interceptProxy?.let { proxy ->
                    runBlocking { proxy.latestClientHello() }
                }
            } else {
                null
            }

            val transportConfig = TransportConfigPayload(
                host = requestURI.host,
                scheme = requestURI.scheme,
                interceptProxyAddr = settings.interceptProxyAddress,
                burpAddr = settings.burpProxyAddress,
                fingerprint = settings.fingerprint,
                hexClientHello = interceptedClientHello ?: settings.hexClientHello?.takeIf { it.isNotBlank() },
                httpTimeout = settings.httpTimeout,
                useInterceptedFingerprint = settings.useInterceptedFingerprint,
                headerOrder = headerOrder
            )
            val goConfigJSON = transportConfig.toJson()
            val uri = URI("https://" + settings.spoofProxyAddress)
            val httpService = HttpService.httpService(uri.host, uri.port, uri.scheme == "https")
            val nextRequest = request.withService(httpService).withAddedHeader(HEADER_KEY, goConfigJSON)

            return ProxyRequestToBeSentAction.continueWith(nextRequest)
        } catch (e: Exception) {
            api.logging().logToError("Http request error: $e")
            return null
        }
    }

    private fun openSettingsWindow() {
        SwingUtilities.invokeLater {
            api.userInterface().openSettingsWindow()
            settingsPanel.uiComponent().let { component ->
                val settingsWindow = api.userInterface().swingUtils().windowForComponent(component)
                settingsWindow?.let {
                    it.isVisible = true
                    it.toFront()
                    it.requestFocus()
                }
            }
        }
    }

    companion object {
        const val NAME: String = "TLS+"
        const val VERSION: String = "0.1.0"
        const val HEADER_KEY: String = "Awesometlsconfig"
    }

    private data class TransportConfigPayload(
        val host: String?,
        val scheme: String?,
        val interceptProxyAddr: String?,
        val burpAddr: String?,
        val fingerprint: String?,
        val hexClientHello: String?,
        val httpTimeout: Int?,
        val useInterceptedFingerprint: Boolean,
        val headerOrder: List<String>
    ) {
        fun toJson(): String {
            val builder = StringBuilder()
            builder.append('{')
            var first = true
            fun appendField(name: String, value: Any?) {
                if (!first) {
                    builder.append(',')
                }
                first = false
                builder.append('"').append(name).append('"').append(':')
                when (value) {
                    null -> builder.append("null")
                    is String -> builder.append(value.toJsonString())
                    is Boolean, is Number -> builder.append(value.toString())
                    is List<*> -> {
                        builder.append('[')
                        var firstElement = true
                        value.forEach { element ->
                            if (!firstElement) {
                                builder.append(',')
                            }
                            firstElement = false
                            when (element) {
                                null -> builder.append("null")
                                is String -> builder.append(element.toJsonString())
                                is Boolean, is Number -> builder.append(element.toString())
                                else -> builder.append("null")
                            }
                        }
                        builder.append(']')
                    }
                    else -> builder.append(value.toString().toJsonString())
                }
            }

            appendField("Host", host)
            appendField("Scheme", scheme)
            appendField("InterceptProxyAddr", interceptProxyAddr)
            appendField("BurpAddr", burpAddr)
            appendField("Fingerprint", fingerprint)
            appendField("HexClientHello", hexClientHello)
            appendField("HttpTimeout", httpTimeout)
            appendField("UseInterceptedFingerprint", useInterceptedFingerprint)
            appendField("HeaderOrder", headerOrder)

            builder.append('}')
            return builder.toString()
        }

        private fun String.toJsonString(): String {
            val out = StringBuilder(length + 2)
            out.append('"')
            for (ch in this) {
                when (ch) {
                    '\\' -> out.append("\\\\")
                    '"' -> out.append("\\\"")
                    '\b' -> out.append("\\b")
                    '\u000C' -> out.append("\\f")
                    '\n' -> out.append("\\n")
                    '\r' -> out.append("\\r")
                    '\t' -> out.append("\\t")
                    else -> {
                        if (ch < ' ') {
                            val hex = ch.code.toString(16).padStart(4, '0')
                            out.append("\\u").append(hex)
                        } else {
                            out.append(ch)
                        }
                    }
                }
            }
            out.append('"')
            return out.toString()
        }
    }
}
