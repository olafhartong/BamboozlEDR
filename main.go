package main

import (
	"bamboozlEDR/cmd"
	"bamboozlEDR/internal"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Styles
var (
	titleStyle = lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#33658A")).
			Padding(0, 1).
			Bold(true)

	menuStyle = lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#33658A")).
			Padding(1, 2)

	logStyle = lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#3B4252")).
			Padding(1, 2)

	statusStyle = lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("205")).
			Padding(0, 1)

	selectedItemStyle = lipgloss.NewStyle().
				Foreground(lipgloss.Color("#65C4FF")).
				Bold(true)

	helpStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("241"))
)

// Menu items
type menuItem struct {
	title   string
	value   string
	desc    string
	submenu []menuItem
}

func (i menuItem) FilterValue() string { return i.title }

// List item delegate
type itemDelegate struct{}

func (d itemDelegate) Height() int                             { return 1 }
func (d itemDelegate) Spacing() int                            { return 0 }
func (d itemDelegate) Update(_ tea.Msg, _ *list.Model) tea.Cmd { return nil }
func (d itemDelegate) Render(w io.Writer, m list.Model, index int, item list.Item) {
	i, ok := item.(menuItem)
	if !ok {
		return
	}

	// Check if this item is selected
	isSelected := index == m.Index()

	str := fmt.Sprintf("%s", i.title)
	if i.desc != "" {
		str += lipgloss.NewStyle().Foreground(lipgloss.Color("241")).Render(" - " + i.desc)
	}

	// Apply selection styling
	if isSelected {
		str = selectedItemStyle.Render("▶ " + str)
	} else {
		str = "  " + str
	}

	fmt.Fprint(w, str)
}

// Application state
type appState int

const (
	stateMainMenu appState = iota
	stateSubMenu
	stateRunning
	stateBufferOverflow
)

// Model for the TUI application
type model struct {
	state           appState
	mainList        list.Model
	subList         list.Model
	viewport        viewport.Model
	logs            []string
	stats           string
	currentProvider string
	subProvider     string
	width           int
	height          int
	isRunning       bool
	stopFunc        func()
	keys            keyMap
}

// Key map
type keyMap struct {
	Up    key.Binding
	Down  key.Binding
	Enter key.Binding
	Back  key.Binding
	Quit  key.Binding
	Help  key.Binding
}

func newKeyMap() keyMap {
	return keyMap{
		Up: key.NewBinding(
			key.WithKeys("up", "k"),
			key.WithHelp("↑/k", "move up"),
		),
		Down: key.NewBinding(
			key.WithKeys("down", "j"),
			key.WithHelp("↓/j", "move down"),
		),
		Enter: key.NewBinding(
			key.WithKeys("enter"),
			key.WithHelp("enter", "select"),
		),
		Back: key.NewBinding(
			key.WithKeys("esc", "backspace"),
			key.WithHelp("esc", "back/stop"),
		),
		Quit: key.NewBinding(
			key.WithKeys("ctrl+c", "q"),
			key.WithHelp("q", "quit"),
		),
		Help: key.NewBinding(
			key.WithKeys("?"),
			key.WithHelp("?", "toggle help"),
		),
	}
}

// Initialize the model
func initialModel() model {
	// Create main menu items
	mainMenuItems := createMainMenuItems()

	// Create main list
	mainList := list.New(mainMenuItems, itemDelegate{}, 0, 0)
	mainList.Title = "Select ETW Provider"
	mainList.SetShowStatusBar(false)
	mainList.SetFilteringEnabled(false)
	mainList.Styles.Title = titleStyle

	// Create sub list
	subList := list.New([]list.Item{}, itemDelegate{}, 0, 0)
	subList.SetShowStatusBar(false)
	subList.SetFilteringEnabled(false)
	subList.Styles.Title = titleStyle

	// Create viewport for logs
	vp := viewport.New(0, 0)

	// Initialize with welcome messages
	initialLogs := []string{
		fmt.Sprintf("[%s] 🛡️  BamboozlEDR TUI Started", time.Now().Format("15:04:05")),
		fmt.Sprintf("[%s] Navigate with ↑/↓, select with Enter, ESC to go back, q to quit", time.Now().Format("15:04:05")),
		fmt.Sprintf("[%s] Select a provider from the menu to generate ETW events", time.Now().Format("15:04:05")),
	}
	vp.SetContent(strings.Join(initialLogs, "\n"))

	return model{
		state:           stateMainMenu,
		mainList:        mainList,
		subList:         subList,
		viewport:        vp,
		logs:            initialLogs,
		currentProvider: "",
		subProvider:     "",
		keys:            newKeyMap(),
	}
}

// Create main menu items (now dynamic to reflect ETW session state)
func createMainMenuItems() []list.Item {
	items := []list.Item{
		menuItem{
			title:   "Microsoft-Antimalware-RTP",
			value:   "antimalwarertp",
			desc:    "Generate real-time protection events",
			submenu: getAntimalwareRTPSubmenu(),
		},
		menuItem{
			title:   "Microsoft-Windows-AMSI",
			value:   "amsi",
			desc:    "Generate AMSI provider events",
			submenu: getAmsiSubmenu(),
		},
		menuItem{
			title:   "Microsoft-Windows-Antimalware",
			value:   "antimalware",
			desc:    "Generate antimalware detection events",
			submenu: getAntimalwareSubmenu(),
		},
		menuItem{
			title:   "Microsoft-Windows-AppLocker",
			value:   "applocker",
			desc:    "Generate AppLocker events",
			submenu: getAppLockerSubmenu(),
		},
		menuItem{
			title:   "Microsoft-Windows-CodeIntegrity",
			value:   "codeintegrity",
			desc:    "Generate Code Integrity events",
			submenu: getCodeIntegritySubmenu(),
		},
		menuItem{
			title:   "Microsoft-Windows-Crypto-DPAPI-Events",
			value:   "DPAPI",
			desc:    "Generate DPAPI access events",
			submenu: getDpapiSubmenu(),
		},
		menuItem{
			title:   "Microsoft-Windows-DotNETRuntime",
			value:   "dotnet",
			desc:    "Generate .NET runtime events",
			submenu: getDotnetSubmenu(),
		},
		menuItem{
			title:   "Microsoft-Windows-Ldap-Client",
			value:   "ldapclient",
			desc:    "Generate LDAP client events",
			submenu: getLdapSubmenu(),
		},
		menuItem{
			title:   "Microsoft-Windows-NTLM",
			value:   "ntlm",
			desc:    "Generate NTLM blocking events",
			submenu: getNTLMSubmenu(),
		},
		menuItem{
			title:   "Microsoft-Windows-PowerShell",
			value:   "powershell",
			desc:    "Generate PowerShell events",
			submenu: getPowerShellSubmenu(),
		},
		menuItem{
			title:   "Microsoft-Windows-RPC",
			value:   "rpc",
			desc:    "Generate RPC function trace events",
			submenu: getRPCSubmenu(),
		},
		menuItem{
			title:   "Microsoft-Windows-TCPIP",
			value:   "tcpip",
			desc:    "Generate TCP/IP network events",
			submenu: getTcpipSubmenu(),
		},
		menuItem{
			title:   "Microsoft-Windows-WMI-Activity",
			value:   "wmiactivity",
			desc:    "Generate WMI activity events",
			submenu: getWmiSubmenu(),
		},
		menuItem{
			title:   "Microsoft-Windows-Windows Defender",
			value:   "defender",
			desc:    "Generate Windows Defender events",
			submenu: getDefenderSubmenu(),
		},
		menuItem{
			title: "Cyber events",
			value: "cyberevents",
			desc:  "Inject data into MDE trace session - No impact on EDR",
		},
		menuItem{
			title: "BamboozlEDR",
			value: "bamboozle",
			desc:  "Execute multiple events to confuse EDR",
		},
		menuItem{
			title: "Buffer Overflow",
			value: "bufferoverflow",
			desc:  "Generate unlimited events from all providers",
		},
	}

	// Only add ETW Trace Monitor option if running as administrator
	if cmd.IsRunningAsAdmin() {
		etwTitle, etwDesc := cmd.GetETWTraceMenuInfo()
		items = append(items, menuItem{
			title: etwTitle,
			value: "etwtraces",
			desc:  etwDesc,
		})
	}

	// Always add Exit option last
	items = append(items, menuItem{
		title: "Exit",
		value: "exit",
		desc:  "Exit the application",
	})

	return items
}

// Submenu definitions
func getAntimalwareSubmenu() []menuItem {
	return []menuItem{
		{title: "Single random malware event", value: "randommalware", desc: "Generate one random malware detection"},
		{title: "Single random benign event", value: "randombenign", desc: "Generate one random benign detection"},
		{title: "Spam malware events", value: "spamantimalware", desc: "Generate multiple malware detections"},
		{title: "Spam benign events", value: "spambenign", desc: "Generate multiple benign detections"},
		{title: "Ransomware", value: "ransomware", desc: "Generate ransomware detection"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

func getAntimalwareRTPSubmenu() []menuItem {
	return []menuItem{
		{title: "RTP detection events", value: "antimalwarertp-detection", desc: "Generate real-time protection detection events (27 + 14)"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

func getRPCSubmenu() []menuItem {
	return []menuItem{
		{title: "Function trace event", value: "rpc-functiontrace", desc: "Generate RPC function trace event (14)"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

func getLdapSubmenu() []menuItem {
	return []menuItem{
		{title: "ADExplorer event", value: "ldap", desc: "Generate ADExplorer LDAP search"},
		{title: "SharpHound events", value: "sharphoundldap", desc: "Generate SharpHound LDAP searches"},
		{title: "Spam LDAP events", value: "randomldap", desc: "Generate multiple LDAP searches"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

func getTcpipSubmenu() []menuItem {
	return []menuItem{
		{title: "Spam TCP/IP events", value: "tcpipspam", desc: "Generate multiple network events"},
		{title: "SMB Scan TCP/IP events", value: "tcpsmbscan", desc: "Generate SMB scanning events"},
		{title: "Single Random TCP/IP event", value: "tcpipsingle", desc: "Generate one random network event"},
		{title: "Single Kerberos TCP/IP event", value: "tcpipkerberos", desc: "Generate Kerberos network event"},
		{title: "Single SMB TCP/IP event", value: "tcpipsmb", desc: "Generate SMB network event"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

func getWmiSubmenu() []menuItem {
	return []menuItem{
		{title: "Single WMI Event 22", value: "wmi", desc: "Generate WMI activity event"},
		{title: "Suspicious WMI Events 22", value: "suspiciouswmi", desc: "Generate suspicious WMI activity"},
		{title: "Spam WMI Events 22", value: "randomwmi", desc: "Generate multiple WMI events"},
		{title: "Single WMI Event 11", value: "wmi11", desc: "Generate WMI event type 11"},
		{title: "Suspicious WMI Events 11", value: "suspiciouswmi11", desc: "Generate suspicious WMI type 11"},
		{title: "Spam WMI Events 11", value: "randomwmi11", desc: "Generate multiple WMI type 11"},
		{title: "Local WMI Event 11", value: "localwmi11", desc: "Generate local WMI event"},
		{title: "Remote WMI Event 11", value: "remotewmi11", desc: "Generate remote WMI event"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

func getAmsiSubmenu() []menuItem {
	return []menuItem{
		{title: "Single AMSI event", value: "amsi", desc: "Generate AMSI scan event"},
		{title: "Suspicious AMSI events", value: "suspiciousamsi", desc: "Generate suspicious AMSI scans"},
		{title: "Spam AMSI events", value: "randomamsi", desc: "Generate multiple AMSI scans"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

func getDefenderSubmenu() []menuItem {
	return []menuItem{
		{title: "Realtime protection enabled (5000)", value: "defenderenabled", desc: "Generate defender enabled event"},
		{title: "Realtime protection disabled (5001)", value: "defenderdisabled", desc: "Generate defender disabled event"},
		{title: "Malware detected + Remediated (1116/1117)", value: "defendermalware", desc: "Generate malware detection event"},
		{title: "Spam Defender events", value: "spamdefender", desc: "Generate multiple defender events"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

func getDotnetSubmenu() []menuItem {
	return []menuItem{
		{title: "Single .NET event", value: "dotnet", desc: "Generate .NET runtime event"},
		{title: "Malicious .NET event", value: "maliciousdotnet", desc: "Generate malicious .NET event"},
		{title: "Spam .NET events (1337)", value: "spamdotnet", desc: "Generate multiple .NET events"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

func getDpapiSubmenu() []menuItem {
	return []menuItem{
		{title: "Single DPAPI event", value: "dpapi", desc: "Generate single DPAPI access event"},
		{title: "Spam DPAPI events", value: "spamdpapi", desc: "Generate multiple DPAPI events"},
		{title: "Infinite DPAPI events", value: "infinitedpapi", desc: "Generate DPAPI events continuously"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

func getPowerShellSubmenu() []menuItem {
	return []menuItem{
		{title: "Single Random PowerShell event", value: "powershellsingle", desc: "Generate single random PowerShell commandlet event"},
		{title: "Random PowerShell AMSI event", value: "powershellamsi", desc: "Generate random PowerShell AMSI scan event"},
		{title: "Spam PowerShell events", value: "powershellspam", desc: "Generate multiple mixed PowerShell events"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

func getCodeIntegritySubmenu() []menuItem {
	return []menuItem{
		{title: "Revoked Driver (3023)", value: "codeintegrity-revokeddriver", desc: "Generate CiRevokedDriverNotLoaded event"},
		{title: "Revoked Image (3036)", value: "codeintegrity-revokedimage", desc: "Generate CiRevokedImageNotLoaded event"},
		{title: "Policy Failure Audit (3076)", value: "codeintegrity-policyfailure", desc: "Generate DeviceGuard policy failure audit"},
		{title: "Policy Failure Block (3077)", value: "codeintegrity-policyfailureblock", desc: "Generate DeviceGuard policy failure"},

		{title: "Spam CodeIntegrity events", value: "codeintegrity-spam", desc: "Generate multiple random CodeIntegrity events"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

func getAppLockerSubmenu() []menuItem {
	return []menuItem{
		{title: "Process Audit (8003)", value: "applocker-processaudit", desc: "Generate AppLocker process audit event"},
		{title: "Process Block (8004)", value: "applocker-processblock", desc: "Generate AppLocker process block event"},
		{title: "Script Audit (8006)", value: "applocker-scriptaudit", desc: "Generate AppLocker script audit event"},
		{title: "Script Block (8007)", value: "applocker-scriptblock", desc: "Generate AppLocker script block event"},
		{title: "Appx Process Audit (8021)", value: "applocker-appxprocessaudit", desc: "Generate AppLocker Appx process audit event"},
		{title: "Appx Process Block (8022)", value: "applocker-appxprocessblock", desc: "Generate AppLocker Appx process block event"},
		{title: "Appx Script Audit (8024)", value: "applocker-appxscriptaudit", desc: "Generate AppLocker Appx script audit event"},
		{title: "Appx Script Block (8025)", value: "applocker-appxscriptblock", desc: "Generate AppLocker Appx script block event"},
		{title: "Spam AppLocker events", value: "applocker-spam", desc: "Generate multiple random AppLocker events"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

func getNTLMSubmenu() []menuItem {
	return []menuItem{
		{title: "NTLM Blocking Event (8001)", value: "ntlm-blocking", desc: "Generate single NTLM blocking event"},
		{title: "Spam NTLM events", value: "ntlm-spam", desc: "Generate multiple random NTLM blocking events"},
		{title: "Back", value: "back", desc: "Return to main menu"},
	}
}

// wrapText wraps text to fit within a specified width
func wrapText(text string, width int) string {
	if width <= 0 {
		return text
	}

	lines := strings.Split(text, "\n")
	var wrappedLines []string

	for _, line := range lines {
		if len(line) <= width {
			wrappedLines = append(wrappedLines, line)
			continue
		}

		// Split long lines
		words := strings.Fields(line)
		if len(words) == 0 {
			wrappedLines = append(wrappedLines, line)
			continue
		}

		currentLine := ""
		for _, word := range words {
			// If adding this word would exceed width, start a new line
			if len(currentLine)+len(word)+1 > width && currentLine != "" {
				wrappedLines = append(wrappedLines, currentLine)
				currentLine = word
			} else {
				if currentLine == "" {
					currentLine = word
				} else {
					currentLine += " " + word
				}
			}
		}
		if currentLine != "" {
			wrappedLines = append(wrappedLines, currentLine)
		}
	}

	return strings.Join(wrappedLines, "\n")
}

// Messages for TUI updates
type logMsg string
type statsMsg string
type finishedMsg struct{}
type actionCompleteMsg struct{}

// Init function (required by tea.Model interface)
func (m model) Init() tea.Cmd {
	return nil
}

// Update function
func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height

		// Resize components
		listHeight := m.height - 10
		logHeight := m.height - 10
		listWidth := m.width/2 - 4
		logWidth := m.width/2 - 4

		m.mainList.SetSize(listWidth, listHeight)
		m.subList.SetSize(listWidth, listHeight)
		m.viewport.Width = logWidth
		m.viewport.Height = logHeight

	case tea.KeyMsg:
		// Handle ESC explicitly first, before list components can process it
		if msg.String() == "esc" {
			if m.state == stateRunning || m.state == stateBufferOverflow {
				// Stop running process
				if m.isRunning && m.stopFunc != nil {
					m.stopFunc()
				}
				m.isRunning = false
				m.state = stateMainMenu
				m.addLog("Process stopped.")
				return m, nil
			} else if m.state == stateSubMenu {
				m.state = stateMainMenu
				return m, nil
			} else if m.state == stateMainMenu {
				// At main menu, ESC does nothing - show help message
				m.addLog("💡 Use 'q' to quit the application, or select 'Exit' from the menu")
				return m, nil
			}
		}

		switch {
		case key.Matches(msg, m.keys.Quit):
			if m.isRunning && m.stopFunc != nil {
				m.stopFunc()
			}
			return m, tea.Quit

		case key.Matches(msg, m.keys.Enter):
			if m.state == stateMainMenu {
				item := m.mainList.SelectedItem().(menuItem)
				if item.value == "exit" {
					return m, tea.Quit
				}

				if len(item.submenu) > 0 {
					// Has submenu
					subItems := make([]list.Item, len(item.submenu))
					for i, sub := range item.submenu {
						subItems[i] = sub
					}
					m.subList.SetItems(subItems)
					m.subList.Title = "Choose " + item.title + " Option"
					m.currentProvider = item.value
					m.state = stateSubMenu
				} else {
					// Direct action
					m.currentProvider = item.value
					m.subProvider = ""
					cmd = m.executeAction()
					cmds = append(cmds, cmd)
				}
			} else if m.state == stateSubMenu {
				item := m.subList.SelectedItem().(menuItem)
				if item.value == "back" {
					m.state = stateMainMenu
				} else {
					m.subProvider = item.value
					cmd = m.executeAction()
					cmds = append(cmds, cmd)
				}
			}
		}

	case logMsg:
		m.addLog(string(msg))

	case statsMsg:
		m.stats = string(msg)

	case finishedMsg:
		m.isRunning = false
		if m.state == stateBufferOverflow {
			m.state = stateMainMenu
		} else {
			m.state = stateMainMenu
		}
		m.addLog("Process completed.")

	case actionCompleteMsg:
		// Action completed
		m.isRunning = false
		m.state = stateMainMenu

		// Refresh main menu if ETW trace session was toggled
		if m.currentProvider == "etwtraces" {
			m.refreshMainMenu()
		}

		m.addLog("Action completed. Returning to main menu.")
		return m, nil
	}

	// Update components based on state
	switch m.state {
	case stateMainMenu:
		m.mainList, cmd = m.mainList.Update(msg)
		cmds = append(cmds, cmd)
	case stateSubMenu:
		m.subList, cmd = m.subList.Update(msg)
		cmds = append(cmds, cmd)
	}

	// Update viewport only with appropriate keys (Page Up/Down, not arrow keys)
	if keyMsg, ok := msg.(tea.KeyMsg); ok {
		// Only allow Page Up/Page Down and other non-navigation keys to reach viewport
		switch keyMsg.String() {
		case "up", "down", "k", "j":
			// Don't pass arrow keys to viewport - they're for menu navigation only
		case "pgup", "pgdown", "home", "end":
			// Allow page navigation keys to scroll logs
			m.viewport, cmd = m.viewport.Update(msg)
			cmds = append(cmds, cmd)
		}
	} else {
		// Pass non-key messages to viewport (resize, etc.)
		m.viewport, cmd = m.viewport.Update(msg)
		cmds = append(cmds, cmd)
	}

	return m, tea.Batch(cmds...)
}

// Add log message and auto-scroll
func (m *model) addLog(msg string) {
	timestamp := time.Now().Format("15:04:05")
	logLine := fmt.Sprintf("[%s] %s", timestamp, msg)
	m.logs = append(m.logs, logLine)

	// Keep only last 1000 log lines
	if len(m.logs) > 1000 {
		m.logs = m.logs[len(m.logs)-1000:]
	}

	// Update viewport content with text wrapping
	content := strings.Join(m.logs, "\n")
	wrappedContent := wrapText(content, m.viewport.Width-2) // -2 for padding
	m.viewport.SetContent(wrappedContent)
	m.viewport.GotoBottom()
}

// Execute the selected action
func (m *model) executeAction() tea.Cmd {
	if m.currentProvider == "bufferoverflow" {
		m.state = stateBufferOverflow
		m.addLog("🚀 Starting Buffer Overflow - maximum throughput mode...")
		m.addLog("Initializing all ETW providers...")
		m.isRunning = true
		return tea.Cmd(func() tea.Msg {
			m.runBufferOverflow()
			return actionCompleteMsg{}
		})
	} else if m.currentProvider == "bamboozle" {
		m.state = stateRunning
		m.addLog("🎯 Starting BamboozlEDR - parallel spam mode...")
		m.addLog("Executing multiple ETW providers simultaneously...")
		m.isRunning = true
		return tea.Cmd(func() tea.Msg {
			m.runBamboozle()
			return actionCompleteMsg{}
		})
	} else {
		m.state = stateRunning
		m.addLog(fmt.Sprintf("▶️  Executing: %s", m.getActionDescription()))
		m.isRunning = true
		return tea.Cmd(func() tea.Msg {
			m.runAction()
			return actionCompleteMsg{}
		})
	}
}

// Get description of current action
func (m *model) getActionDescription() string {
	if m.subProvider != "" {
		return fmt.Sprintf("%s - %s", m.currentProvider, m.subProvider)
	}
	return m.currentProvider
}

// refreshMainMenu updates the main menu with current ETW session state
func (m *model) refreshMainMenu() {
	// Get updated menu items
	updatedItems := createMainMenuItems()

	// Update the main list with new items
	m.mainList.SetItems(updatedItems)

	m.addLog("Menu refreshed to reflect ETW session state")
}

// Run buffer overflow mode
func (m *model) runBufferOverflow() {
	// Initialize systems
	cmd.InitializeProviderStats()
	cmd.InitializeGuidPool(100000)

	m.addLog("Initializing advanced performance optimizations...")
	m.addLog("Press ESC to stop all infinite spam functions")

	// Set stop function
	stopChan := make(chan bool)
	m.stopFunc = func() {
		close(stopChan)
	}

	var wg sync.WaitGroup
	wg.Add(11) // Added one more for stats updater, DPAPI, PowerShell, CodeIntegrity, and AppLocker

	// Start stats updater goroutine
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				statsTable := cmd.GetProviderStatsTable()
				// Send stats to TUI (this will be handled in Update function)
				go func() {
					if logWriter, ok := log.Writer().(*logWriter); ok && logWriter.program != nil {
						logWriter.program.Send(statsMsg(statsTable))
					}
				}()
			case <-stopChan:
				return
			}
		}
	}()

	// Start all spam functions
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				cmd.WriteInfiniteAntimalwareEvent("threat")
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				cmd.WriteInfiniteAntimalwareEvent("benign")
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				cmd.WriteInfiniteRandomLdapEventOriginal()
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				cmd.WriteInfiniteTcpipEvent()
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				cmd.WriteInfiniteRandomWmiEvent()
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				cmd.WriteInfiniteRandomAmsiEvent()
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				cmd.WriteInfiniteDPAPIEvent()
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				cmd.WriteInfiniteRandomPowerShellEvent()
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				cmd.WriteInfiniteRandomCodeIntegrityEvents()
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				cmd.WriteInfiniteRandomAppLockerEvents()
			}
		}
	}()

	wg.Wait()
}

// Run bamboozle mode - parallel spam functions
func (m *model) runBamboozle() {
	m.addLog("🎯 Bamboozling the EDR with parallel spam attacks...")
	m.addLog("Press ESC to stop all spam functions")

	// Set stop function
	stopChan := make(chan bool)
	m.stopFunc = func() {
		close(stopChan)
	}

	var wg sync.WaitGroup
	wg.Add(7) // Seven spam functions running in parallel (added DPAPI, PowerShell, CodeIntegrity, and AppLocker)

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				log.Println("🌐 Generating LDAP search events...")
				cmd.WriteRandomLdapEvent()
				log.Println("LDAP events generated successfully")
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				log.Println("🌐 Generating TCP/IP network events...")
				cmd.WriteTcpipEvent("spam", "random")
				log.Println("TCP/IP events generated successfully")
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				log.Println("🦠 Generating antimalware threat events...")
				cmd.WriteAntimalwareEvent("threat")
				log.Println("Antimalware threat events generated successfully")
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				log.Println("🔐 Generating DPAPI events...")
				cmd.WriteSpamDPAPIEvent()
				log.Println("DPAPI events generated successfully")
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				log.Println("🟦 Generating PowerShell events...")
				cmd.WriteRandomPowerShellEvent()
				log.Println("PowerShell events generated successfully")
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				log.Println("🛡️ Generating CodeIntegrity events...")
				cmd.WriteInfiniteRandomCodeIntegrityEvents()
				log.Println("CodeIntegrity events generated successfully")
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()

	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopChan:
				return
			default:
				log.Println("🔒 Generating AppLocker events...")
				cmd.WriteInfiniteRandomAppLockerEvents()
				log.Println("AppLocker events generated successfully")
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()

	m.addLog("🎭 Bamboozled the EDR - running parallel spam to multiple providers")
	m.addLog("📊 Multiple ETW providers hitting capping limits simultaneously...")

	wg.Wait()
}

// Run regular action
func (m *model) runAction() {
	// Action completion is now handled by actionCompleteMsg

	switch m.currentProvider {
	case "antimalware":
		switch m.subProvider {
		case "randommalware":
			log.Println("Generating random malware detection event...")
			if err := cmd.WriteAntimalwareEvent("random"); err != nil {
				log.Printf("Failed to generate random malware event: %v", err)
			} else {
				log.Println("Random malware event generated successfully")
			}
		case "randombenign":
			log.Println("Generating random benign detection event...")
			if err := cmd.WriteAntimalwareEvent("randombenign"); err != nil {
				log.Printf("Failed to generate random benign event: %v", err)
			} else {
				log.Println("Random benign event generated successfully")
			}
		case "spamantimalware":
			log.Println("Generating malware threat detection events...")
			if err := cmd.WriteAntimalwareEvent("threat"); err != nil {
				log.Printf("Failed to generate malware threat events: %v", err)
			} else {
				log.Println("Malware threat events generated successfully")
			}
		case "spambenign":
			log.Println("Generating benign detection events...")
			if err := cmd.WriteAntimalwareEvent("benign"); err != nil {
				log.Printf("Failed to generate benign events: %v", err)
			} else {
				log.Println("Benign events generated successfully")
			}
		case "ransomware":
			log.Println("Generating ransomware detection event...")
			if err := cmd.WriteAntimalwareEvent("ransom"); err != nil {
				log.Printf("Failed to generate ransomware event: %v", err)
			} else {
				log.Println("Ransomware event generated successfully")
			}
		}
	case "antimalwarertp":
		switch m.subProvider {
		case "antimalwarertp-detection":
			log.Println("Generating Microsoft-Antimalware-RTP detection events...")
			if err := cmd.WriteAntimalwareRTPDetectionEvent(); err != nil {
				log.Printf("Failed to generate Microsoft-Antimalware-RTP detection events: %v", err)
			} else {
				log.Println("Microsoft-Antimalware-RTP detection events generated successfully")
			}
		}
	case "rpc":
		switch m.subProvider {
		case "rpc-functiontrace":
			log.Println("Generating Microsoft-Windows-RPC function trace event...")
			cmd.WriteRPCFunctionTraceEvent()
			log.Println("Microsoft-Windows-RPC function trace event generated successfully")
		}
	case "DPAPI":
		switch m.subProvider {
		case "dpapi":
			log.Println("Generating single DPAPI access event...")
			cmd.WriteDPAPIEvent()
			log.Println("DPAPI event generated successfully")
		case "spamdpapi":
			log.Println("Generating multiple DPAPI events...")
			cmd.WriteSpamDPAPIEvent()
			log.Println("DPAPI spam events generated successfully")
		case "infinitedpapi":
			log.Println("Generating infinite DPAPI events...")
			cmd.WriteInfiniteDPAPIEvent()
			log.Println("DPAPI infinite events completed")
		}
	case "ldapclient":
		switch m.subProvider {
		case "ldap":
			log.Println("Generating ADExplorer LDAP search event...")
			cmd.WriteLdapEvent()
			log.Println("LDAP event generated successfully")
		case "sharphoundldap":
			log.Println("Generating SharpHound LDAP search events...")
			cmd.WriteSharpHoundLdapEvent()
			log.Println("SharpHound LDAP events generated successfully")
		case "randomldap":
			log.Println("Generating random LDAP search events...")
			cmd.WriteRandomLdapEvent()
			log.Println("Random LDAP events generated successfully")
		}
	case "tcpip":
		switch m.subProvider {
		case "tcpipspam":
			cmd.WriteTcpipEvent("spam", "random")
		case "tcpsmbscan":
			cmd.WriteTcpipEvent("scan", "smb")
		case "tcpipsingle":
			cmd.WriteTcpipEvent("single", "random")
		case "tcpipkerberos":
			cmd.WriteTcpipEvent("single", "kerberos")
		case "tcpipsmb":
			cmd.WriteTcpipEvent("single", "smb")
		}
	case "wmiactivity":
		switch m.subProvider {
		case "wmi":
			cmd.WriteWmiEvent()
		case "suspiciouswmi":
			cmd.WriteSuspiciousWmiEvent()
		case "randomwmi":
			cmd.WriteRandomWmiEvent()
		case "wmi11":
			cmd.WriteWmiEvent11()
		case "suspiciouswmi11":
			cmd.WriteSuspiciousWmiEvent11()
		case "randomwmi11":
			cmd.WriteRandomWmiEvent11()
		case "localwmi11":
			cmd.WriteLocalWmiEvent11()
		case "remotewmi11":
			cmd.WriteRemoteWmiEvent11()
		}
	case "amsi":
		switch m.subProvider {
		case "amsi":
			cmd.WriteAmsiEvent()
		case "suspiciousamsi":
			cmd.WriteSuspiciousAmsiEvent()
		case "randomamsi":
			cmd.WriteRandomAmsiEvent()
		}
	case "powershell":
		switch m.subProvider {
		case "powershellsingle":
			log.Println("Generating single random PowerShell event...")
			cmd.WriteRandomSinglePowerShellEvent()
			log.Println("PowerShell event generated successfully")
		case "powershellamsi":
			log.Println("Generating random PowerShell AMSI event...")
			cmd.WriteRandomSinglePowerShellAmsiEvent()
			log.Println("PowerShell AMSI event generated successfully")
		case "powershellspam":
			log.Println("Generating multiple PowerShell events...")
			cmd.WriteRandomPowerShellEvent()
			log.Println("PowerShell spam events generated successfully")
		}
	case "defender":
		switch m.subProvider {
		case "defenderenabled":
			cmd.WriteDefenderEnabledEvent()
		case "defenderdisabled":
			cmd.WriteDefenderDisabledEvent()
		case "defendermalware":
			cmd.WriteDefenderMalwareDetectedEvent()
		case "spamdefender":
			cmd.WriteSpamDefenderEvent()
		}
	case "dotnet":
		switch m.subProvider {
		case "dotnet":
			cmd.WriteDotNetEvent()
		case "maliciousdotnet":
			cmd.WriteMaliciousDotNetEvent()
		case "spamdotnet":
			cmd.WriteSpamDotNetEvent()
		}
	case "codeintegrity":
		switch m.subProvider {
		case "codeintegrity-revokeddriver":
			log.Println("Generating CodeIntegrity CiRevokedDriverNotLoaded event (3023)...")
			cmd.WriteCodeIntegrityRevokedDriverEvent()
			log.Println("CodeIntegrity revoked driver event generated successfully")
		case "codeintegrity-revokedimage":
			log.Println("Generating CodeIntegrity CiRevokedImageNotLoaded event (3036)...")
			cmd.WriteCodeIntegrityRevokedImageEvent()
			log.Println("CodeIntegrity revoked image event generated successfully")
		case "codeintegrity-policyfailure":
			log.Println("Generating CodeIntegrity DeviceGuard policy failure audit event (3076)...")
			cmd.WriteCodeIntegrityPolicyFailureEvent()
			log.Println("CodeIntegrity policy failure audit event generated successfully")
		case "codeintegrity-policyfailureblock":
			log.Println("Generating CodeIntegrity DeviceGuard policy failure event (3077)...")
			cmd.WriteCodeIntegrityPolicyFailureBlockEvent()
			log.Println("CodeIntegrity policy failure block event generated successfully")

		case "codeintegrity-spam":
			log.Println("Generating multiple random CodeIntegrity events...")
			cmd.WriteInfiniteRandomCodeIntegrityEvents()
			log.Println("CodeIntegrity spam events completed")
		}
	case "applocker":
		switch m.subProvider {
		case "applocker-processaudit":
			log.Println("Generating AppLocker Process Audit event (8003)...")
			cmd.WriteAppLockerProcessAuditEvent()
			log.Println("AppLocker process audit event generated successfully")
		case "applocker-processblock":
			log.Println("Generating AppLocker Process Block event (8004)...")
			cmd.WriteAppLockerProcessBlockEvent()
			log.Println("AppLocker process block event generated successfully")
		case "applocker-scriptaudit":
			log.Println("Generating AppLocker Script Audit event (8006)...")
			cmd.WriteAppLockerScriptAuditEvent()
			log.Println("AppLocker script audit event generated successfully")
		case "applocker-scriptblock":
			log.Println("Generating AppLocker Script Block event (8007)...")
			cmd.WriteAppLockerScriptBlockEvent()
			log.Println("AppLocker script block event generated successfully")
		case "applocker-appxprocessaudit":
			log.Println("Generating AppLocker Appx Process Audit event (8021)...")
			cmd.WriteAppLockerAppxProcessAuditEvent()
			log.Println("AppLocker Appx process audit event generated successfully")
		case "applocker-appxprocessblock":
			log.Println("Generating AppLocker Appx Process Block event (8022)...")
			cmd.WriteAppLockerAppxProcessBlockEvent()
			log.Println("AppLocker Appx process block event generated successfully")
		case "applocker-appxscriptaudit":
			log.Println("Generating AppLocker Appx Script Audit event (8024)...")
			cmd.WriteAppLockerAppxScriptAuditEvent()
			log.Println("AppLocker Appx script audit event generated successfully")
		case "applocker-appxscriptblock":
			log.Println("Generating AppLocker Appx Script Block event (8025)...")
			cmd.WriteAppLockerAppxScriptBlockEvent()
			log.Println("AppLocker Appx script block event generated successfully")
		case "applocker-spam":
			log.Println("Generating multiple random AppLocker events...")
			cmd.WriteInfiniteRandomAppLockerEvents()
			log.Println("AppLocker spam events completed")
		}
	case "ntlm":
		switch m.subProvider {
		case "ntlm-blocking":
			log.Println("Generating NTLM blocking event (8001)...")
			cmd.WriteNTLMBlockingEvent()
			log.Println("NTLM blocking event generated successfully")
		case "ntlm-spam":
			log.Println("Generating multiple random NTLM blocking events...")
			cmd.WriteInfiniteRandomNTLMEvents()
			log.Println("NTLM spam events completed")
		}
	case "cyberevents":
		cmd.WriteCyberEvent()
	case "etwtraces":
		cmd.WriteETWTraceSession()
	}

	// Add completion message
	m.addLog(fmt.Sprintf("✅ Completed: %s", m.getActionDescription()))
}

// View function
func (m model) View() string {
	if m.width == 0 {
		return "Loading..."
	}

	// Header
	header := titleStyle.Render("🛡️  BamboozlEDR - ETW Event Generator")

	// Create two columns: menu and logs
	var leftPanel, rightPanel string

	switch m.state {
	case stateMainMenu:
		leftPanel = menuStyle.Render(m.mainList.View())
	case stateSubMenu:
		leftPanel = menuStyle.Render(m.subList.View())
	case stateRunning:
		leftPanel = menuStyle.Render("Running: " + m.getActionDescription() + "\n\nPress ESC to stop")
	case stateBufferOverflow:
		statusText := "Buffer Overflow Mode\nMaximum Throughput\n\n"
		statusText += "🚀 All ETW Providers Active\n"
		statusText += "📊 Real-time Statistics →\n\n"
		statusText += "Press ESC to stop all functions"
		leftPanel = menuStyle.Render(statusText)
	}

	// Right panel with logs or stats
	var logTitle string
	var logContent string

	if m.state == stateBufferOverflow {
		// Show statistics table in the right panel during Buffer Overflow
		logTitle = titleStyle.Render("📊 Buffer Overflow Statistics")
		if m.stats != "" {
			logContent = wrapText(m.stats, m.viewport.Width-2) // -2 for padding
		} else {
			logContent = "Initializing statistics...\nWaiting for ETW events..."
		}
	} else {
		// Show regular logs for all other states
		logTitle = titleStyle.Render("📋 Event Logs")
		logContent = m.viewport.View()
	}

	rightPanel = lipgloss.JoinVertical(lipgloss.Left, logTitle, logStyle.Render(logContent))

	// Combine panels
	mainContent := lipgloss.JoinHorizontal(lipgloss.Top, leftPanel, rightPanel)

	// Footer
	var help string
	if m.state == stateBufferOverflow || m.state == stateRunning {
		help = helpStyle.Render("ESC: stop • q: quit • PgUp/PgDn: scroll logs")
	} else {
		help = helpStyle.Render("↑/↓: navigate • enter: select • esc: back • q: quit • PgUp/PgDn: scroll logs")
	}

	// Combine all
	return lipgloss.JoinVertical(
		lipgloss.Left,
		header,
		"",
		mainContent,
		"",
		help,
	)
}

// Custom log writer to capture log output
type logWriter struct {
	program *tea.Program
}

func (w *logWriter) Write(p []byte) (n int, err error) {
	if w.program != nil {
		w.program.Send(logMsg(strings.TrimSpace(string(p))))
	}
	return len(p), nil
}

func main() {
	internal.Banner()

	// Check for existing NotMDE ETW session before starting TUI (only if running as admin)
	if cmd.IsRunningAsAdmin() {
		cmd.CheckExistingETWSession()
	}

	// Create TUI model
	m := initialModel()

	// Start the TUI program
	p := tea.NewProgram(m, tea.WithAltScreen())

	// Set up custom log writer to capture all log output
	logWriter := &logWriter{program: p}
	log.SetOutput(logWriter)
	log.SetFlags(0) // Remove timestamp since we add our own

	if _, err := p.Run(); err != nil {
		log.Fatal(err)
	}
}
