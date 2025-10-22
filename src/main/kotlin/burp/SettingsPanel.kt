package burp

import burp.api.montoya.ui.Theme
import burp.api.montoya.ui.UserInterface
import burp.api.montoya.ui.settings.SettingsPanel as MontoyaSettingsPanel
import java.awt.*
import java.awt.event.KeyEvent
import javax.swing.*
import javax.swing.border.Border
import javax.swing.border.EmptyBorder
import javax.swing.border.LineBorder
import javax.swing.event.DocumentEvent
import javax.swing.event.DocumentListener
import javax.swing.text.Document


/**
 * Compact, readable Settings UI for Burp.
 * - Titled sections (Proxy, TLS, Network)
 * - Inline help text (smaller, muted)
 * - Consistent two-column form grid
 * - Inline validation (field border + help text)
 * - Reasonable max width, scrollable when needed
 */
class SettingsPanel(
    private val settings: Settings,
    private val burpUi: UserInterface
) : JPanel(BorderLayout()), MontoyaSettingsPanel {

    // --- Themed hero components ---
    private val heroBadge = JLabel("BURP SUITE").apply {
        border = EmptyBorder(4, 10, 4, 10)
        isOpaque = true
    }
    private val heroTitle = JLabel("TLS+")
    private val heroSubtitle = JLabel("Sharper TLS fingerprinting with streamlined controls.")
    private val heroHelper = JLabel("Tailor ClientHello behaviour, proxy routing, and intercepted fingerprints without leaving Burp.")
    private val heroPanel = object : JPanel(BorderLayout()) {
        init {
            border = EmptyBorder(18, 24, 18, 24)
            isOpaque = false
        }

        override fun paintComponent(g: Graphics) {
            val p = palette
            val g2 = g.create() as Graphics2D
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
            val gradient = GradientPaint(
                0f,
                0f,
                p.heroGradientStart,
                width.toFloat(),
                height.toFloat(),
                p.heroGradientEnd
            )
            g2.paint = gradient
            g2.fillRoundRect(0, 0, width, height, 24, 24)
            g2.dispose()
            super.paintComponent(g)
        }
    }

    private val sectionHeaders = mutableListOf<JLabel>()
    private val cards = mutableListOf<JPanel>()
    private val formLabels = mutableListOf<JLabel>()
    private val helpLabels = mutableListOf<JLabel>()
    private val cardContentBorder = EmptyBorder(16, 18, 16, 18)

    private var palette: Palette = paletteForTheme(burpUi.currentTheme())
    private var lastTheme: Theme = burpUi.currentTheme()

    // --- General controls ---
    private val listenField = JTextField()
    private val hexClientHelloField = JTextField()
    private val fingerprintCombo = JComboBox<String>()
    private val timeoutSpinner = JSpinner(SpinnerNumberModel(30, 1, 300, 1))
    private val applyBtn = JButton("Apply")
    private val resetBtn = JButton("Reset")

    // --- Advanced controls ---
    private val useInterceptedCheck = JCheckBox("Use intercepted TLS fingerprint")
    private val interceptAddrField = JTextField()
    private val burpAddrField = JTextField()
    private val applyAdvBtn = JButton("Apply")
    private val resetAdvBtn = JButton("Reset")

    // keep original borders for validation toggling
    private val originalBorders = mutableMapOf<JComponent, Border?>()

    init {
        border = EmptyBorder(8, 8, 8, 8)

        add(buildHeader(), BorderLayout.NORTH)

        val tabs = JTabbedPane().apply {
            border = EmptyBorder(12, 4, 0, 4)
            tabLayoutPolicy = JTabbedPane.SCROLL_TAB_LAYOUT
            addTab("TLS+", makeScrollable(buildSettingsPanel()))
            addTab("Advanced", makeScrollable(buildAdvancedPanel()))
        }
        add(tabs, BorderLayout.CENTER)

        styleButtons()
        applyPalette(palette)
        loadFromSettings()
        wireEvents()
        updateDirty(false)

        // Keyboard: Ctrl/Cmd+Enter -> Apply on active tab
        val applyAction = object : AbstractAction() {
            override fun actionPerformed(e: java.awt.event.ActionEvent?) {
                if (tabs.selectedIndex == 0) applyGeneral() else applyAdvanced()
            }
        }
        val im = getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
        val km = actionMap
        val key = KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, Toolkit.getDefaultToolkit().menuShortcutKeyMaskEx)
        im.put(key, "apply"); km.put("apply", applyAction)
    }

    // region Builders

    private fun buildHeader(): JComponent {
        heroBadge.font = heroBadge.font.deriveFont(Font.BOLD, heroBadge.font.size2D - 1f)
        heroTitle.font = heroTitle.font.deriveFont(Font.BOLD, heroTitle.font.size2D + 12f)
        heroSubtitle.font = heroSubtitle.font.deriveFont(heroSubtitle.font.size2D + 1.5f)

        val textCol = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            isOpaque = false
            add(heroTitle)
            add(Box.createVerticalStrut(6))
            add(heroSubtitle)
            add(Box.createVerticalStrut(4))
            add(heroHelper)
        }

        val meta = JPanel(BorderLayout()).apply {
            isOpaque = false
            add(heroBadge, BorderLayout.NORTH)
        }

        heroPanel.removeAll()
        heroPanel.add(textCol, BorderLayout.CENTER)
        heroPanel.add(meta, BorderLayout.EAST)
        heroPanel.minimumSize = Dimension(0, 120)
        heroPanel.maximumSize = Dimension(Int.MAX_VALUE, 220)
        return heroPanel
    }

    private fun buildSettingsPanel(): JComponent {
        val content = verticalBox()
        content.add(section("Proxy") {
            formRow(
                label = "Listen address:",
                field = listenField,
                help = "Local address the TLS+ proxy listens on (host:port). Requires extension reload.")
        })
        content.add(section("TLS") {
            formRow(
                label = "Hex Client Hello:",
                field = hexClientHelloField,
                help = "Provide a hex-encoded ClientHello. Leave empty to auto-detect.")
            formRow(
                label = "Fingerprint:",
                field = fingerprintCombo,
                help = "Choose predefined TLS JA3-like fingerprint.")
        })
        content.add(section("Network") {
            formRow(
                label = "HTTP timeout (s):",
                field = timeoutSpinner,
                help = "Connection establishment timeout (1–300 seconds).")
        })
        content.add(buttonStrip(applyBtn, resetBtn))
        return wrapCentered(content)
    }

    private fun buildAdvancedPanel(): JComponent {
        val content = verticalBox()
        content.add(section("Fingerprint") {
            val row = JPanel(FlowLayout(FlowLayout.LEFT, 8, 0))
            row.isOpaque = false
            row.add(useInterceptedCheck)
            row.add(helpLabel("Use fingerprint captured from last intercepted TLS handshake."))
            row.alignmentX = Component.LEFT_ALIGNMENT
            add(row)
        })
        content.add(section("Proxy forwarding") {
            formRow(
                label = "Intercept proxy address:",
                field = interceptAddrField,
                help = "Where your client should point (host:port). Requires extension reload.")
            formRow(
                label = "Burp proxy address:",
                field = burpAddrField,
                help = "Upstream Burp proxy (host:port), optional.")
        })
        content.add(buttonStrip(applyAdvBtn, resetAdvBtn))
        return wrapCentered(content)
    }

    // compact, readable section wrapper
    private fun section(title: String, body: JPanel.() -> Unit): JComponent {
        val inner = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            isOpaque = false
            body()
        }

        val header = JLabel(title).apply {
            font = font.deriveFont(Font.BOLD, font.size2D + 1.5f)
            border = EmptyBorder(0, 0, 8, 0)
        }
        sectionHeaders += header

        val card = JPanel(BorderLayout()).apply {
            isOpaque = true
            add(header, BorderLayout.NORTH)
            add(inner, BorderLayout.CENTER)
        }
        cards += card

        return JPanel(BorderLayout()).apply {
            isOpaque = false
            border = EmptyBorder(0, 0, 12, 0)
            add(card, BorderLayout.CENTER)
            alignmentX = Component.LEFT_ALIGNMENT
        }
    }

    private fun verticalBox(): JPanel = JPanel().apply {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        alignmentX = Component.LEFT_ALIGNMENT
        isOpaque = false
    }

    private fun wrapCentered(content: JComponent): JComponent {
        // Cap width so form doesn’t stretch across ultra-wide Burp window
        content.maximumSize = Dimension(760, Int.MAX_VALUE)
        content.alignmentY = Component.TOP_ALIGNMENT
        val wrapper = JPanel()
        wrapper.layout = BoxLayout(wrapper, BoxLayout.X_AXIS)
        wrapper.isOpaque = false
        wrapper.add(Box.createHorizontalGlue())
        wrapper.add(content)
        wrapper.add(Box.createHorizontalGlue())
        wrapper.border = EmptyBorder(4, 4, 4, 12)
        return wrapper
    }

    private fun buttonStrip(vararg buttons: JButton): JComponent {
        val p = JPanel(FlowLayout(FlowLayout.RIGHT, 8, 4))
        p.isOpaque = false
        p.border = EmptyBorder(12, 0, 0, 0)
        buttons.forEach(p::add)
        p.alignmentX = Component.LEFT_ALIGNMENT
        return p
    }

    private fun makeScrollable(c: JComponent) = JScrollPane(c).apply {
        border = EmptyBorder(0, 0, 0, 0)
        horizontalScrollBarPolicy = ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER
        isOpaque = false
        viewport.isOpaque = false
        viewportBorder = null
        verticalScrollBar.unitIncrement = 16
    }

    /** two‑column row with optional help under the field */
    private fun JPanel.formRow(label: String, field: JComponent, help: String? = null) {
        val row = JPanel(GridBagLayout())
        val c = GridBagConstraints().apply {
            insets = Insets(4, 6, 2, 6)
            anchor = GridBagConstraints.WEST
            fill = GridBagConstraints.HORIZONTAL
        }
        val lbl = JLabel(label).apply {
            preferredSize = Dimension(170, preferredSize.height) // consistent label column
            horizontalAlignment = SwingConstants.RIGHT
            labelFor = field
        }
        formLabels += lbl
        field.toolTipText = help
        if (field is JTextField) field.columns = 28
        if (field is JSpinner) (field.model as? SpinnerNumberModel)?.also { field.preferredSize = Dimension(120, field.preferredSize.height) }

        originalBorders.putIfAbsent(field, field.border)

        c.gridx = 0; c.gridy = 0; c.weightx = 0.0
        row.add(lbl, c)
        c.gridx = 1; c.gridy = 0; c.weightx = 1.0
        row.add(field, c)

        help?.let {
            val helpL = helpLabel(it)
            c.gridx = 1; c.gridy = 1; c.weightx = 1.0
            row.add(helpL, c)
        }
        row.isOpaque = false
        row.alignmentX = Component.LEFT_ALIGNMENT
        row.border = EmptyBorder(0, 0, 12, 0)
        this.add(row)
    }

    private fun helpLabel(text: String): JLabel {
        val label = JLabel(text)
        label.font = label.font.deriveFont(label.font.size2D - 1.5f)
        helpLabels += label
        return label
    }

    private fun styleButtons() {
        val hand = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
        listOf(applyBtn, applyAdvBtn).forEach {
            it.font = it.font.deriveFont(Font.BOLD)
            it.cursor = hand
            it.margin = Insets(6, 14, 6, 14)
        }
        listOf(resetBtn, resetAdvBtn).forEach {
            it.cursor = hand
            it.margin = Insets(6, 12, 6, 12)
        }
    }

    // endregion

    // region Wiring & state

    private fun wireEvents() {
        applyBtn.addActionListener { applyGeneral() }
        resetBtn.addActionListener { loadFromSettings(); updateDirty(false); clearValidation() }
        applyAdvBtn.addActionListener { applyAdvanced() }
        resetAdvBtn.addActionListener { loadFromSettings(); updateDirty(false); clearValidation() }

        fun Document.watch() = addDocumentListener(object : DocumentListener {
            override fun insertUpdate(e: DocumentEvent?) = updateDirty(true)
            override fun removeUpdate(e: DocumentEvent?) = updateDirty(true)
            override fun changedUpdate(e: DocumentEvent?) = updateDirty(true)
        })
        listenField.document.watch(); hexClientHelloField.document.watch()
        interceptAddrField.document.watch(); burpAddrField.document.watch()
        timeoutSpinner.addChangeListener { updateDirty(true) }
        fingerprintCombo.addActionListener { updateDirty(true) }
        useInterceptedCheck.addItemListener { updateDirty(true) }
    }

    private fun loadFromSettings() {
        // width hints
        listOf(listenField, hexClientHelloField, interceptAddrField, burpAddrField).forEach {
            it.columns = 28
            it.maximumSize = Dimension(Int.MAX_VALUE, it.preferredSize.height)
        }

        listenField.text = settings.spoofProxyAddress
        hexClientHelloField.text = settings.hexClientHello.orEmpty()

        fingerprintCombo.removeAllItems()
        settings.fingerprints.sorted().forEach { fingerprintCombo.addItem(it) }
        fingerprintCombo.selectedItem = settings.fingerprint
        fingerprintCombo.prototypeDisplayValue = "Chrome120xxxxxxxx" // keeps a stable width

        timeoutSpinner.value = settings.httpTimeout.coerceIn(1, 300)
        interceptAddrField.text = settings.interceptProxyAddress
        burpAddrField.text = settings.burpProxyAddress
        useInterceptedCheck.isSelected = settings.useInterceptedFingerprint
    }

    private fun updateDirty(dirty: Boolean) {
        listOf(applyBtn, resetBtn, applyAdvBtn, resetAdvBtn).forEach { it.isEnabled = dirty }
    }

    private fun clearValidation() {
        (originalBorders.keys).forEach { it.border = originalBorders[it] }
    }

    // endregion

    // region Apply + validation

    private fun applyGeneral() {
        clearValidation()
        val errs = mutableListOf<String>()
        validateHostPort(listenField.text)?.also { markInvalid(listenField); errs += "Listen address: $it" }
        validateHexOrEmpty(hexClientHelloField.text)?.also { markInvalid(hexClientHelloField); errs += "Hex Client Hello: $it" }
        val timeout = (timeoutSpinner.value as? Int) ?: 10
        if (timeout !in 1..300) errs += "HTTP timeout must be between 1 and 300 seconds."

        if (errs.isNotEmpty()) {
            JOptionPane.showMessageDialog(this, errs.joinToString("\n"), "Invalid settings", JOptionPane.ERROR_MESSAGE)
            return
        }

        settings.spoofProxyAddress = listenField.text.trim()
        settings.hexClientHello = hexClientHelloField.text.trim().ifEmpty { null }
        settings.fingerprint = (fingerprintCombo.selectedItem as? String) ?: settings.fingerprint
        settings.httpTimeout = timeout
        updateDirty(false)
        JOptionPane.showMessageDialog(this, "Saved.", "Settings", JOptionPane.INFORMATION_MESSAGE)
    }

    private fun applyAdvanced() {
        clearValidation()
        val errs = mutableListOf<String>()
        validateHostPort(interceptAddrField.text)?.also { markInvalid(interceptAddrField); errs += "Intercept proxy address: $it" }
        validateHostPort(burpAddrField.text)?.also { markInvalid(burpAddrField); errs += "Burp proxy address: $it" }

        if (errs.isNotEmpty()) {
            JOptionPane.showMessageDialog(this, errs.joinToString("\n"), "Invalid settings", JOptionPane.ERROR_MESSAGE)
            return
        }

        settings.interceptProxyAddress = interceptAddrField.text.trim()
        settings.burpProxyAddress = burpAddrField.text.trim()
        settings.useInterceptedFingerprint = useInterceptedCheck.isSelected
        updateDirty(false)
        JOptionPane.showMessageDialog(this, "Saved.", "Settings", JOptionPane.INFORMATION_MESSAGE)
    }

    private fun markInvalid(c: JComponent) {
        val danger = Color(0xCC4A4A)
        c.border = BorderFactory.createLineBorder(danger, 1)
    }

    private fun validateHostPort(input: String): String? {
        val trimmed = input.trim()
        val m = HOST_PORT.matchEntire(trimmed) ?: return "use host:port (e.g., 127.0.0.1:8080)."
        val port = m.groupValues[2].toInt()
        return if (port in 1..65535) null else "port must be 1–65535."
    }

    private fun validateHexOrEmpty(input: String): String? {
        val v = input.trim()
        if (v.isEmpty()) return null
        if (!HEX.matches(v)) return "hex only (0-9a-f), no spaces."
        if (v.length % 2 != 0) return "must have an even number of hex characters."
        return null
    }

    override fun paintComponent(g: Graphics) {
        ensurePalette()
        super.paintComponent(g)
    }

    private fun ensurePalette() {
        val theme = burpUi.currentTheme()
        if (theme != lastTheme) {
            lastTheme = theme
            applyPalette(paletteForTheme(theme))
        }
    }

    private fun applyPalette(newPalette: Palette) {
        palette = newPalette
        background = newPalette.background

        heroBadge.foreground = newPalette.heroBadgeForeground
        heroBadge.background = newPalette.heroBadgeBackground
        heroTitle.foreground = newPalette.heroTitle
        heroSubtitle.foreground = newPalette.heroSubtitle
        heroHelper.foreground = newPalette.heroHelper

        sectionHeaders.forEach { it.foreground = newPalette.sectionHeader }
        cards.forEach { card ->
            card.background = newPalette.cardBackground
            card.border = BorderFactory.createCompoundBorder(
                LineBorder(newPalette.cardBorder, 1, true),
                cardContentBorder
            )
        }
        formLabels.forEach { it.foreground = newPalette.formLabel }
        helpLabels.forEach { it.foreground = newPalette.helpText }

        listOf(applyBtn, applyAdvBtn).forEach {
            it.background = newPalette.primaryButtonBackground
            it.foreground = newPalette.primaryButtonForeground
            it.isOpaque = true
            it.border = BorderFactory.createCompoundBorder(
                LineBorder(newPalette.primaryButtonBorder, 1, true),
                EmptyBorder(6, 18, 6, 18)
            )
        }
        listOf(resetBtn, resetAdvBtn).forEach {
            it.background = newPalette.secondaryButtonBackground
            it.foreground = newPalette.secondaryButtonForeground
            it.isOpaque = true
            it.border = BorderFactory.createCompoundBorder(
                LineBorder(newPalette.secondaryButtonBorder, 1, true),
                EmptyBorder(6, 16, 6, 16)
            )
        }

        heroPanel.repaint()
        repaint()
    }

    override fun uiComponent(): JComponent = this

    override fun keywords(): Set<String> = setOf(
        "tls+", "tlsplus", "proxy", "fingerprint", "clienthello", "ja3", "timeout"
    )

    private fun paletteForTheme(theme: Theme): Palette = when (theme) {
        Theme.DARK -> DARK_PALETTE
        Theme.LIGHT -> LIGHT_PALETTE
    }

    private data class Palette(
        val background: Color,
        val heroGradientStart: Color,
        val heroGradientEnd: Color,
        val heroBadgeForeground: Color,
        val heroBadgeBackground: Color,
        val heroTitle: Color,
        val heroSubtitle: Color,
        val heroHelper: Color,
        val sectionHeader: Color,
        val cardBackground: Color,
        val cardBorder: Color,
        val formLabel: Color,
        val helpText: Color,
        val primaryButtonBackground: Color,
        val primaryButtonForeground: Color,
        val primaryButtonBorder: Color,
        val secondaryButtonBackground: Color,
        val secondaryButtonForeground: Color,
        val secondaryButtonBorder: Color
    )

    companion object {
        private val HOST_PORT = Regex("([^:\\s]+):(\\d{1,5})")
        private val HEX = Regex("^[0-9a-fA-F]+$")

        private val LIGHT_PALETTE = Palette(
            background = Color(0xFFFFFF),
            heroGradientStart = Color(0x162B48),
            heroGradientEnd = Color(0x0B6BCB),
            heroBadgeForeground = Color(0xE8F1FF),
            heroBadgeBackground = Color(0x10213B),
            heroTitle = Color(0xF5FAFF),
            heroSubtitle = Color(0xE8F1FF),
            heroHelper = Color(0xDEE6F3),
            sectionHeader = Color(0x1E2C44),
            cardBackground = Color(0xF6F8FB),
            cardBorder = Color(0xCCD7EA),
            formLabel = Color(0x233250),
            helpText = Color(0x5F6B85),
            primaryButtonBackground = Color(0x0B6BCB),
            primaryButtonForeground = Color(0xF5FAFF),
            primaryButtonBorder = Color(0x084E92),
            secondaryButtonBackground = Color(0xFFFFFF),
            secondaryButtonForeground = Color(0x2D3951),
            secondaryButtonBorder = Color(0xCCD7EA)
        )

        private val DARK_PALETTE = Palette(
            background = Color(0x0E141F),
            heroGradientStart = Color(0x101A2C),
            heroGradientEnd = Color(0x1665B5),
            heroBadgeForeground = Color(0xD6E3FF),
            heroBadgeBackground = Color(0x1F2C45),
            heroTitle = Color(0xF5FAFF),
            heroSubtitle = Color(0xC9DAFF),
            heroHelper = Color(0x96A8CE),
            sectionHeader = Color(0xD4E0FF),
            cardBackground = Color(0x161F2E),
            cardBorder = Color(0x2A3A55),
            formLabel = Color(0xC2D0EE),
            helpText = Color(0x7C8BB0),
            primaryButtonBackground = Color(0x1F7FE5),
            primaryButtonForeground = Color(0xF5FAFF),
            primaryButtonBorder = Color(0x165CAB),
            secondaryButtonBackground = Color(0x1F2A3C),
            secondaryButtonForeground = Color(0xD6E2FF),
            secondaryButtonBorder = Color(0x2F3D54)
        )
    }
}
