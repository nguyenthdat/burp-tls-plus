package burp

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import burp.api.montoya.proxy.http.InterceptedRequest
import burp.api.montoya.proxy.http.ProxyRequestHandler
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction
import burp.api.montoya.ui.menu.BasicMenuItem
import burp.api.montoya.ui.menu.Menu
import uniffi.tlsplus.stopServer
import javax.swing.SwingUtilities

@Suppress("unused")
class Extension : BurpExtension {
    private lateinit var api: MontoyaApi
    private lateinit var settings: Settings
    private lateinit var settingsPanel: SettingsPanel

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
            val err =
                stopServer()

            err?.isEmpty()?.let {
                if (!it) {
                    api.logging().logToError(err)
                }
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
            // TODO: Start the TLS Plus proxy server and handle starting error
        }.start()
    }

    private fun processHttpRequest(request: InterceptedRequest): ProxyRequestToBeSentAction? {
        try {
//            val requestURI = URI(request.url())
//
//            if (requestURI.host.equals("tlsplus-error")) {
//                throw Error(String(request.body().bytes, StandardCharsets.UTF_8))
//            }
//
//            val headerOrder = arrayOfNulls<String>(request.headers().size)
//            for (i in request.headers().indices) {
//                headerOrder[i] = request.headers()[i].name()
//            }
//
//            val transportConfig = settings.toTransportConfig()
//            transportConfig.Host = requestURI.host
//            transportConfig.Scheme = requestURI.scheme
//            transportConfig.HeaderOrder = headerOrder
//
//            val goConfigJSON = gson.toJson(transportConfig)
//            val uri = URI("https://" + settings.spoofProxyAddress)
//            val httpService = HttpService.httpService(uri.host, uri.port, uri.scheme == "https")
//            val nextRequest = request.withService(httpService).withAddedHeader(HEADER_KEY, goConfigJSON)
//
//            return ProxyRequestToBeSentAction.continueWith(nextRequest)
            return null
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
        const val HEADER_KEY: String = "tlsplusconfig"
    }
}
