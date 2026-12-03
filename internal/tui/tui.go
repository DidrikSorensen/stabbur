// Package tui is the interactive interface shown by "ssh -t git@host".
// Every action goes through the service package, so the TUI cannot do more
// than the SSH commands can.
package tui

import (
	"fmt"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/DidrikSorensen/stabbur/internal/service"
	"github.com/DidrikSorensen/stabbur/internal/sshkey"
	"github.com/DidrikSorensen/stabbur/internal/store"
)

// Run starts the interface on the current terminal.
func Run(svc *service.Service) error {
	_, err := tea.NewProgram(newModel(svc)).Run()
	return err
}

type tab int

const (
	tabRepos tab = iota
	tabKeys
	tabUsers
	tabAccess
)

var tabTitles = map[tab]string{tabRepos: "Repos", tabKeys: "My keys", tabUsers: "Users", tabAccess: "Access"}

type mode int

const (
	modeList mode = iota
	modeRepo
	modeUser
	modeForm
	modeConfirm
)

type form struct {
	title  string
	labels []string
	inputs []textinput.Model
	focus  int
	back   mode
	submit func(vals []string) (string, error)
}

type confirm struct {
	question string
	back     mode
	action   func() (string, error)
}

type model struct {
	svc    *service.Service
	admin  bool
	host   string
	tabs   []tab
	active int
	cursor map[tab]int

	repos []service.RepoEntry
	keys  []sshkey.Key
	users []service.UserEntry
	rules []store.Rule

	mode     mode
	repoInfo service.RepoInfo
	user     string
	userKeys []sshkey.Key
	userCur  int
	form     *form
	confirm  *confirm

	status    string
	statusErr bool
	width     int
	height    int
}

var (
	accent    = lipgloss.Color("#b5452f") // stabbur red
	titleSt   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#ffffff")).Background(accent).Padding(0, 1)
	tabSt     = lipgloss.NewStyle().Padding(0, 1).Foreground(lipgloss.Color("245"))
	tabActSt  = lipgloss.NewStyle().Padding(0, 1).Bold(true).Foreground(accent).Underline(true)
	dimSt     = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	selSt     = lipgloss.NewStyle().Bold(true).Foreground(accent)
	headSt    = lipgloss.NewStyle().Bold(true)
	errSt     = lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	okSt      = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	boxSt     = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(accent).Padding(0, 1)
	chromeLen = 5 // header, tabs, blank line, status, help
)

func newModel(svc *service.Service) *model {
	m := &model{svc: svc, admin: svc.IsAdmin(), cursor: map[tab]int{}, width: 80, height: 24}
	m.tabs = []tab{tabRepos}
	if !svc.Local {
		m.tabs = append(m.tabs, tabKeys)
	}
	if m.admin {
		m.tabs = append(m.tabs, tabUsers, tabAccess)
	}
	if cfg, err := svc.Store.LoadConfig(); err == nil {
		m.host = cfg.Host
	}
	m.reload()
	return m
}

func (m *model) tab() tab { return m.tabs[m.active] }

func (m *model) setStatus(msg string, err error) {
	if err != nil {
		m.status, m.statusErr = err.Error(), true
		return
	}
	m.status, m.statusErr = msg, false
}

// reload fetches everything again. Cheap at the scale stabbur is meant for.
func (m *model) reload() {
	var err error
	if m.repos, err = m.svc.Repos(); err != nil {
		m.setStatus("", err)
	}
	if !m.svc.Local {
		if m.keys, err = m.svc.Keys(m.svc.Actor); err != nil {
			m.setStatus("", err)
		}
	}
	if m.admin {
		if m.users, err = m.svc.Users(); err != nil {
			m.setStatus("", err)
		}
		if m.rules, err = m.svc.Rules(); err != nil {
			m.setStatus("", err)
		}
	}
	if m.user != "" {
		if m.userKeys, err = m.svc.Keys(m.user); err != nil {
			m.setStatus("", err)
		}
		m.userCur = clamp(m.userCur, len(m.userKeys))
	}
	for _, t := range m.tabs {
		m.cursor[t] = clamp(m.cursor[t], m.rows(t))
	}
}

func (m *model) rows(t tab) int {
	switch t {
	case tabRepos:
		return len(m.repos)
	case tabKeys:
		return len(m.keys)
	case tabUsers:
		return len(m.users)
	case tabAccess:
		return len(m.rules)
	}
	return 0
}

func clamp(i, n int) int {
	if i >= n {
		i = n - 1
	}
	if i < 0 {
		i = 0
	}
	return i
}

func (m *model) Init() tea.Cmd { return nil }

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case tea.KeyPressMsg:
		if msg.String() == "ctrl+c" {
			return m, tea.Quit
		}
		switch m.mode {
		case modeForm:
			return m.updateForm(msg)
		case modeConfirm:
			return m.updateConfirm(msg)
		case modeRepo:
			return m.updateRepo(msg)
		case modeUser:
			return m.updateUser(msg)
		default:
			return m.updateList(msg)
		}
	}
	if m.mode == modeForm {
		return m.forwardToInput(msg)
	}
	return m, nil
}

// --- list mode -------------------------------------------------------------------

func (m *model) updateList(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	t := m.tab()
	cur := m.cursor[t]
	switch msg.String() {
	case "q", "esc":
		return m, tea.Quit
	case "tab", "right", "l":
		m.active = (m.active + 1) % len(m.tabs)
		m.status = ""
	case "shift+tab", "left", "h":
		m.active = (m.active + len(m.tabs) - 1) % len(m.tabs)
		m.status = ""
	case "1", "2", "3", "4":
		if i := int(msg.String()[0] - '1'); i < len(m.tabs) {
			m.active = i
			m.status = ""
		}
	case "up", "k":
		m.cursor[t] = clamp(cur-1, m.rows(t))
	case "down", "j":
		m.cursor[t] = clamp(cur+1, m.rows(t))
	case "home", "g":
		m.cursor[t] = 0
	case "end", "G":
		m.cursor[t] = clamp(m.rows(t)-1, m.rows(t))
	case "r":
		m.reload()
		m.setStatus("refreshed", nil)
	case "enter":
		return m.open()
	default:
		return m.listAction(msg.String())
	}
	return m, nil
}

func (m *model) open() (tea.Model, tea.Cmd) {
	t, cur := m.tab(), m.cursor[m.tab()]
	switch {
	case t == tabRepos && cur < len(m.repos):
		info, err := m.svc.Repo(m.repos[cur].Name)
		if err != nil {
			m.setStatus("", err)
			return m, nil
		}
		m.repoInfo, m.mode, m.status = info, modeRepo, ""
	case t == tabUsers && cur < len(m.users):
		m.user, m.userCur, m.status = m.users[cur].Name, 0, ""
		m.reload()
		m.mode = modeUser
	}
	return m, nil
}

func (m *model) listAction(key string) (tea.Model, tea.Cmd) {
	t, cur := m.tab(), m.cursor[m.tab()]
	switch {
	case t == tabRepos && key == "n" && m.admin:
		return m.openForm("New repository", modeList, []string{"name"}, []string{"ggid/new-thing"},
			func(v []string) (string, error) {
				r, err := m.svc.CreateRepo(v[0])
				if err != nil {
					return "", err
				}
				return "created " + r.Name + " — git clone " + r.CloneURL, nil
			})
	case t == tabKeys && key == "a":
		return m.openForm("Add a public key", modeList, []string{"key"}, []string{"ssh-ed25519 AAAA... you@laptop"},
			func(v []string) (string, error) { return m.addKey(m.svc.Actor, v[0]) })
	case t == tabKeys && key == "d" && cur < len(m.keys):
		k := m.keys[cur]
		m.ask(fmt.Sprintf("Remove your key %s (%s)?", k.Fingerprint(), k.Comment), modeList, func() (string, error) {
			return "removed " + k.Fingerprint(), m.svc.RemoveKey(m.svc.Actor, k.Fingerprint())
		})
	case t == tabUsers && key == "a":
		return m.openForm("New user", modeList, []string{"name", "public key"}, []string{"alice", "ssh-ed25519 AAAA... alice@laptop"},
			func(v []string) (string, error) {
				k, err := sshkey.Parse(v[1])
				if err != nil {
					return "", err
				}
				return "created user " + v[0], m.svc.AddUser(v[0], []sshkey.Key{k})
			})
	case t == tabUsers && key == "d" && cur < len(m.users):
		u := m.users[cur].Name
		m.ask(fmt.Sprintf("Delete user %s with all keys and access rules?", u), modeList, func() (string, error) {
			return "deleted user " + u, m.svc.RemoveUser(u)
		})
	case t == tabUsers && key == "t" && cur < len(m.users):
		u := m.users[cur]
		verb := map[bool]string{true: "Take admin rights from", false: "Give admin rights to"}[u.Admin]
		m.ask(fmt.Sprintf("%s %s?", verb, u.Name), modeList, func() (string, error) {
			return "updated " + u.Name, m.svc.SetAdmin(u.Name, !u.Admin)
		})
	case t == tabAccess && key == "a":
		return m.openForm("Grant access", modeList, []string{"user", "pattern", "level"}, []string{"alice or *", "infra, ggid/* or *", "read or write"},
			func(v []string) (string, error) {
				lvl, err := store.ParseLevel(strings.TrimSpace(v[2]))
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("%s has %s on %s", v[0], lvl, v[1]), m.svc.Grant(strings.TrimSpace(v[0]), strings.TrimSpace(v[1]), lvl)
			})
	case t == tabAccess && key == "d" && cur < len(m.rules):
		r := m.rules[cur]
		m.ask(fmt.Sprintf("Revoke %s %s on %s?", r.User, r.Level, r.Pattern), modeList, func() (string, error) {
			return "revoked", m.svc.Revoke(r.User, r.Pattern)
		})
	}
	return m, nil
}

func (m *model) addKey(user, text string) (string, error) {
	k, err := sshkey.Parse(text)
	if err != nil {
		return "", err
	}
	return "added " + k.Fingerprint(), m.svc.AddKeys(user, []sshkey.Key{k})
}

// --- detail views -----------------------------------------------------------------

func (m *model) updateRepo(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "backspace", "enter":
		m.mode = modeList
	case "q":
		return m, tea.Quit
	}
	return m, nil
}

func (m *model) updateUser(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "backspace":
		m.mode, m.user = modeList, ""
	case "q":
		return m, tea.Quit
	case "up", "k":
		m.userCur = clamp(m.userCur-1, len(m.userKeys))
	case "down", "j":
		m.userCur = clamp(m.userCur+1, len(m.userKeys))
	case "a":
		u := m.user
		return m.openForm("Add a key to "+u, modeUser, []string{"key"}, []string{"ssh-ed25519 AAAA..."},
			func(v []string) (string, error) { return m.addKey(u, v[0]) })
	case "d":
		if m.userCur < len(m.userKeys) {
			u, k := m.user, m.userKeys[m.userCur]
			m.ask(fmt.Sprintf("Remove key %s from %s?", k.Fingerprint(), u), modeUser, func() (string, error) {
				return "removed " + k.Fingerprint(), m.svc.RemoveKey(u, k.Fingerprint())
			})
		}
	}
	return m, nil
}

// --- forms and confirmations -------------------------------------------------------------

func (m *model) openForm(title string, back mode, labels, placeholders []string, submit func([]string) (string, error)) (tea.Model, tea.Cmd) {
	f := &form{title: title, labels: labels, back: back, submit: submit}
	for i := range labels {
		in := textinput.New()
		in.Prompt = ""
		in.Placeholder = placeholders[i]
		in.CharLimit = 16 * 1024
		in.SetWidth(max(20, min(70, m.width-16)))
		f.inputs = append(f.inputs, in)
	}
	m.form, m.mode, m.status = f, modeForm, ""
	return m, f.inputs[0].Focus()
}

func (m *model) updateForm(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	f := m.form
	switch msg.String() {
	case "esc":
		m.mode, m.form = f.back, nil
		return m, nil
	case "tab", "down":
		return m, m.focusField((f.focus + 1) % len(f.inputs))
	case "shift+tab", "up":
		return m, m.focusField((f.focus + len(f.inputs) - 1) % len(f.inputs))
	case "enter":
		if f.focus < len(f.inputs)-1 {
			return m, m.focusField(f.focus + 1)
		}
		vals := make([]string, len(f.inputs))
		for i, in := range f.inputs {
			vals[i] = strings.TrimSpace(in.Value())
		}
		msgText, err := f.submit(vals)
		m.setStatus(msgText, err)
		if err != nil {
			return m, nil // keep the form so the input can be fixed
		}
		m.mode, m.form = f.back, nil
		m.reload()
		return m, nil
	}
	return m.forwardToInput(msg)
}

func (m *model) forwardToInput(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	m.form.inputs[m.form.focus], cmd = m.form.inputs[m.form.focus].Update(msg)
	return m, cmd
}

func (m *model) focusField(i int) tea.Cmd {
	m.form.inputs[m.form.focus].Blur()
	m.form.focus = i
	return m.form.inputs[i].Focus()
}

func (m *model) ask(question string, back mode, action func() (string, error)) {
	m.confirm, m.mode, m.status = &confirm{question: question, back: back, action: action}, modeConfirm, ""
}

func (m *model) updateConfirm(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	c := m.confirm
	switch msg.String() {
	case "y", "Y":
		text, err := c.action()
		m.setStatus(text, err)
		m.mode, m.confirm = c.back, nil
		m.reload()
	case "n", "N", "esc", "q":
		m.mode, m.confirm = c.back, nil
	}
	return m, nil
}

// --- rendering ------------------------------------------------------------------------

func (m *model) View() tea.View {
	var b strings.Builder
	role := "user"
	if m.admin {
		role = "admin"
	}
	b.WriteString(titleSt.Render("stabbur") + dimSt.Render(fmt.Sprintf("  %s · %s · %s", m.svc.Who(), role, m.host)) + "\n")

	var tabs []string
	for i, t := range m.tabs {
		label := fmt.Sprintf("%d %s", i+1, tabTitles[t])
		if i == m.active {
			tabs = append(tabs, tabActSt.Render(label))
		} else {
			tabs = append(tabs, tabSt.Render(label))
		}
	}
	b.WriteString(strings.Join(tabs, "") + "\n\n")

	body, help := m.body()
	b.WriteString(body)

	lines := strings.Split(b.String(), "\n")
	for len(lines) < m.height-2 {
		lines = append(lines, "")
	}
	if len(lines) > m.height-2 && m.height > 2 {
		lines = lines[:m.height-2]
	}
	status := ""
	if m.status != "" {
		status = okSt.Render(m.status)
		if m.statusErr {
			status = errSt.Render(m.status)
		}
	}
	lines = append(lines, status, dimSt.Render(help))
	for i, l := range lines {
		lines[i] = ansi.Truncate(l, m.width, "…")
	}
	v := tea.NewView(strings.Join(lines, "\n"))
	v.AltScreen = true
	v.WindowTitle = "stabbur"
	return v
}

func (m *model) body() (string, string) {
	switch m.mode {
	case modeForm:
		return m.viewForm(), "enter next/submit · tab move · esc cancel"
	case modeConfirm:
		return boxSt.Render(m.confirm.question + "\n\n" + headSt.Render("y") + " yes   " + headSt.Render("n") + " no"), "y confirm · n cancel"
	case modeRepo:
		return m.viewRepo(), "esc back · q quit"
	case modeUser:
		return m.viewUser(), "↑/↓ select · a add key · d remove key · esc back · q quit"
	}
	nav := "←/→ tabs · ↑/↓ select · r refresh · q quit"
	switch m.tab() {
	case tabRepos:
		help := "enter details · " + nav
		if m.admin {
			help = "enter details · n new · " + nav
		}
		return m.viewRepos(), help
	case tabKeys:
		return m.viewKeys(), "a add · d remove · " + nav
	case tabUsers:
		return m.viewUsers(), "enter keys · a add · d delete · t toggle admin · " + nav
	case tabAccess:
		return m.viewRules(), "a grant · d revoke · " + nav
	}
	return "", nav
}

// table renders a header and rows with the selected row highlighted, scrolled
// so the cursor stays visible.
func (m *model) table(header []string, rows [][]string, cursor int, empty string) string {
	if len(rows) == 0 {
		return dimSt.Render(empty)
	}
	widths := make([]int, len(header))
	for _, r := range append([][]string{header}, rows...) {
		for i, c := range r {
			widths[i] = max(widths[i], lipgloss.Width(c))
		}
	}
	format := func(r []string) string {
		cells := make([]string, len(r))
		for i, c := range r {
			cells[i] = c + strings.Repeat(" ", widths[i]-lipgloss.Width(c))
		}
		return strings.Join(cells, "  ")
	}
	avail := max(1, m.height-chromeLen-2)
	start := 0
	if cursor >= avail {
		start = cursor - avail + 1
	}
	end := min(len(rows), start+avail)
	var b strings.Builder
	b.WriteString("  " + headSt.Render(format(header)) + "\n")
	for i := start; i < end; i++ {
		if i == cursor {
			b.WriteString(selSt.Render("› "+format(rows[i])) + "\n")
		} else {
			b.WriteString("  " + format(rows[i]) + "\n")
		}
	}
	return b.String()
}

func (m *model) viewRepos() string {
	rows := make([][]string, len(m.repos))
	for i, r := range m.repos {
		rows[i] = []string{r.Name, r.Level.String(), r.CloneURL}
	}
	empty := "No repositories you can access yet."
	if m.admin {
		empty = "No repositories yet. Press n to create one."
	}
	return m.table([]string{"REPOSITORY", "ACCESS", "CLONE URL"}, rows, m.cursor[tabRepos], empty)
}

func keyRows(keys []sshkey.Key) [][]string {
	rows := make([][]string, len(keys))
	for i, k := range keys {
		rows[i] = []string{k.Fingerprint(), k.Type, k.Comment}
	}
	return rows
}

func (m *model) viewKeys() string {
	return m.table([]string{"FINGERPRINT", "TYPE", "COMMENT"}, keyRows(m.keys), m.cursor[tabKeys], "No keys.")
}

func (m *model) viewUsers() string {
	rows := make([][]string, len(m.users))
	for i, u := range m.users {
		role := "user"
		if u.Admin {
			role = "admin"
		}
		rows[i] = []string{u.Name, role, fmt.Sprint(u.Keys)}
	}
	return m.table([]string{"USER", "ROLE", "KEYS"}, rows, m.cursor[tabUsers], "No users.")
}

func (m *model) viewRules() string {
	rows := make([][]string, len(m.rules))
	for i, r := range m.rules {
		rows[i] = []string{r.Pattern, r.User, r.Level.String()}
	}
	return m.table([]string{"PATTERN", "USER", "LEVEL"}, rows, m.cursor[tabAccess],
		"No rules: only admins can reach repositories. Press a to grant access.")
}

func (m *model) viewRepo() string {
	r := m.repoInfo
	var b strings.Builder
	b.WriteString(headSt.Render(r.Name) + "\n\n")
	fmt.Fprintf(&b, "  %s %s\n", dimSt.Render("access"), r.Level)
	fmt.Fprintf(&b, "  %s  git clone %s\n", dimSt.Render("clone"), r.CloneURL)
	fmt.Fprintf(&b, "  %s   %s\n\n", dimSt.Render("head"), r.Head)
	if len(r.Branches) == 0 {
		b.WriteString(dimSt.Render("  Empty repository. Push to it with:") + "\n")
		fmt.Fprintf(&b, "    git remote add origin %s\n    git push -u origin main\n", r.CloneURL)
		return b.String()
	}
	rows := make([][]string, len(r.Branches))
	for i, br := range r.Branches {
		rows[i] = []string{br.Name, br.Commit, br.When, br.Subject}
	}
	b.WriteString(m.table([]string{"BRANCH", "COMMIT", "WHEN", "SUBJECT"}, rows, -1, ""))
	return b.String()
}

func (m *model) viewUser() string {
	var b strings.Builder
	b.WriteString(headSt.Render("User "+m.user) + "\n\n")
	b.WriteString(m.table([]string{"FINGERPRINT", "TYPE", "COMMENT"}, keyRows(m.userKeys), m.userCur, "No keys."))
	var grants []string
	for _, r := range m.rules {
		if r.User == m.user || r.User == store.AllUsers {
			grants = append(grants, fmt.Sprintf("  %s %s (rule for %s)", r.Pattern, r.Level, r.User))
		}
	}
	b.WriteString("\n" + headSt.Render("Access") + "\n")
	if m.svc.Store.IsAdmin(m.user) {
		b.WriteString("  admin: write on every repository\n")
	} else if len(grants) == 0 {
		b.WriteString(dimSt.Render("  no rules") + "\n")
	} else {
		b.WriteString(strings.Join(grants, "\n") + "\n")
	}
	return b.String()
}

func (m *model) viewForm() string {
	f := m.form
	var b strings.Builder
	b.WriteString(headSt.Render(f.title) + "\n\n")
	for i, in := range f.inputs {
		label := fmt.Sprintf("%-11s", f.labels[i])
		if i == f.focus {
			label = selSt.Render(label)
		} else {
			label = dimSt.Render(label)
		}
		b.WriteString(label + " " + in.View() + "\n")
	}
	return boxSt.Render(strings.TrimRight(b.String(), "\n"))
}
