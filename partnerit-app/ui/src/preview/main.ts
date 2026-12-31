// PREVIEW-ONLY: the development preview of the window (preview.html, `npm run preview:ui`). It mounts the real page
// with Tauri's IPC mocked and fake data, so every view can be looked at and screenshotted in a browser without the
// application. Not part of the production build (Vite builds index.html only; scripts/check-no-preview.mjs checks).
//
// Query parameters:
//   lang=en|pl            the interface language
//   fallback=1            behave as a WebView with none of the newer platform features
//   missing=a,b           behave as a WebView without the named features of features.ts (the mix of a real WebView)
//   screen=login|login-waiting|login-error|starting|mode-choice|workspace (default workspace)
//   loginerror=<code>     with screen=login-error: how the last login ended (`login.error.<code>`, default refused)
//   notice=<code>         with screen=login: why the login screen is shown (`login.notice.<code>`)
//   problem=<code>        with screen=login: Log in is refused with this error (`errors.<code>`, e.g. login_view_failed)
//   login=through         the cores' own logins (cores.rs `login`): the core in use signed in through another core,
//                         one other core signed in, the rest in need of a new login (with cores=many or remote)
//   revokedcopy=needs_login|network|storage  with login=through: a revoked window may still hold a copy of the login of the
//                         cores that need a new one
//   askecho=0             the agent's CLI does not show a task pasted into it (a question whose words no pattern knows)
//   selectmore=1          with desktop=web-select: the page's list has more options than the core sends
//   clis=ok|mixed|missing|unknown|pi|opencode|grok|antigravity|windows|windows-missing|fail  the agent CLIs of the core in use (fixtures.ts `agentClis`); fail: no answer
//   roles=operator        the roles of the account that is signed in (default admin,operator)
//   mode=server|standalone the work mode in force (default server); standalone has no account and no synchronisation
//   pinned=1              the environment variable PARTNERIT_WORK_MODE sets the mode: the settings show it read-only
//   pinned=core           the local PartnerIT core's configuration locks the mode (source `core`): read-only too
//   screen=core-failed    the core could not be linked: link=<code> says why (default core_link_lost, a lost link)
//   dialog=core-question  the linked core asks to confirm another window's pairing; questions=2 queues a second one
//   modeerror=1           PARTNERIT_WORK_MODE held something that is not a mode and was ignored
//   notices=off           the system's notifications about waiting commands are switched off; noticesfail=1: the
//                         application cannot save a change of them
//   modefail=1            the application refuses a change of the mode (the settings file cannot be written)
//   choice=standalone|server|none  on screen=mode-choice: a tile chosen, or the form sent with nothing chosen
//   submit=1              on screen=mode-choice: the choice sent, so the "restarting" state is shown
//   scroll=end            on screen=mode-choice: scrolled to the end (what is under the tiles in a short window)
//   control=agents|own    with panel=sessions: the cases of who has control of a session in place of the other sessions,
//                         agents' sessions (held, paused, free, left by an agent, ended) or the person's own
//   scroll=agents         with panel=sessions: the panel scrolled to its list of agents
//   scroll=rdp            with panel=sessions: the panel scrolled to its first RDP row
//   scroll=display        with panel=sessions: the panel scrolled to its first display session
//   dialog=takeover|disconnect-rdp  with the sessions panel: handing the first RDP session to an agent, or its
//                         Disconnect confirmation
//   tab=1..4              the tab shown (1 shell, 2 Claude Code, 3 Copilot not guarded, 4 view of session ssh-2)
//   panel=approvals|sessions|sync
//   view=audit|incidents|issues|kb  (kb-mock.ts lists the parameters of the Systems view and of the question about a new
//                         host, issues-mock.ts those of the Issues view, workspaces-mock.ts those of workspaces)
//   incfilter=all         with view=incidents: the filter set to every incident, so the decided ones show
//   incquiet=1            the open incidents are one too large to check and one that is probably an example: no attention
//   tablist=1             the list of all tabs, open (with tabs=mixed or tabs=many)
//   incformat=all         with view=incidents: three more incidents, whose secret's format is valid, invalid and expired
//   dialog=password|passphrase|code|su|hostkey|agent|shortcuts|disconnect|again (a password asked again after an answer)
//   asker=agent|view      with dialog=password|passphrase|code|su|hostkey|again (or toast=notice): who caused the question
//                         of ssh. agent: the Claude Code conversation (its tab is tab 2); view: the session ssh-2 (its
//                         view is tab 4). Without it the question has no open tab and the workspace dialog shows it
//                         (ssh-questions.ts). With another tab=… shown, the tab is marked and a notification offers it
//   asker=person          with person=1: the person's own SSH session user-web01 (its tab: persontab=ssh)
//   asker=conversation    the question names an agent conversation whose tab is not open: the workspace dialog
//   dialog=settings|mode-confirm|mode-restarting  the settings, the question before a change of the work mode, and
//                         what is shown after the confirmation (also with screen=login)
//   menu=tools|new      the Menu of the top bar (with who is signed in), or the "+" with what opens a new tab
//   tip=mode              the hint of the work mode in the status bar, shown where the hint is a popover
//   incact=details|confirm|dismiss  with view=incidents: the first incident that is a secret unfolded, or decided so
//   incevidence=gone|old|strange|noplace|cut  the original lines: not held any more, unknown to an older core, with a long
//                         line and unseen characters, without the value's place, only the beginning of the value
//   increfuse=1           every decision on an incident is refused
//   toast=hold|incident|sync|notice
//   toast=ended|ended-late|ended-many  a held command ended without the person's decision: nobody answered in time, the
//                         person's Approve came after that, or five at once ended with their agent
//   sync=up_to_date|sending|offline|halted|problem
//   holds=0|1|2           how many commands are held (default 1 with panel=approvals or toast=hold); rdp, vnc, web: one of
//                         that kind; shell: one whose line tells neither its directory nor its paths, agent unknown
//   ended=1               five commands that no longer wait for approval, one of each way to end (`approvals_ended`)
//   tabs=many             eight more terminals, to see the tab strip overflow
//   tabs=mixed            seven more tabs of every kind (desktops, pages, session views, terminals) with long titles
//   tabs=crowd            those and eight more terminals: more than fit at any width
//   tabs=long             three tabs and one more with a long session name: longtab=web (default)|rdp|vnc|view|ssh
//   pair=2,last           two tabs shown together, by their places in the order they were opened, or by a view's name (pair=2,audit); layout=rows one above the
//                         other; share=0.6 the first one's part; work=second the keyboard in the second; then=3 a third tab selected
//   names=2:Login form|4:Production  names a person gave to tabs; naming=2 the field of a tab's name; tabmenu=2 its menu; nametext= what stands in the field; shells=1 the shells give their terminals titles; copymenu=1 the menu of selected text; termmenu=1 that of a terminal; news=1 an agent finished and terminals wrote behind the shown tab; team=claude:working,codex:done agents and what they do (or `held`: a command waits for approval); find=error the search in the terminal, findsteps=3 so many matches earlier, findcase=1 by case, findalt=1 in a program on the whole screen; splitmenu=1
//                         the menu before the first tab
//   window=tab, away=…, drag=…  tabs in windows of their own: tab-windows-mock.ts lists them
//   tabset=shell,claude,claude-long,copilot,view,web  exactly these tabs, in this order, in place of the four the workspace opens
//                         with (claude-long, web: with a long name); a kind may come more than once
//   tab=last              the tab opened last is shown (with tabs=mixed: the view of ai-127-0-0-1-vnc-5902)
//   agentcli=codex|opencode|pi|grok|antigravity  the third tab (tab=3, Copilot CLI by default) is an agent of that CLI; the agenterror=
//                         and agent= cases below that name the Copilot tab apply to it, and its incident (the
//                         unchecked output) names that CLI's route
//   agenterror=keyring|codexhooks|codexcheck|projectmcp  the third tab is refused by Codex's preparation: the login is in the
//                         system keyring, Codex would not run the guard hooks, the hooks could not be checked
//   agenterror=grokpolicy|grokpolicyserver|grokmcp|grokhooks|grokversion|grokdirectory|grokcheck  the third tab is refused by
//                         Grok Build's preparation (agentcli=grok; fixtures.ts GROK_REFUSALS); cursor: Grok Build is missing and
//                         only the older cursor-agent is there
//   agenterror=agywindows|agyadc|agymcp|agymcpproject|agyoff|agyhooks|agyprompts|agylater|agyversion|agydirectory|agycheck  the
//                         third tab is refused by Antigravity CLI's preparation (agentcli=antigravity; fixtures.ts ANTIGRAVITY_REFUSALS)
//   agent=noprompts       the agent of the third tab is not guarded because its prompts are not checked (agentcli=antigravity)
//   agent=projectwarnings the same for what a project brings (Copilot, Codex, OpenCode)
//   incmore=<n>           with view=incidents: the second incident stands for n more secrets
//   webcert=timeout|no_window|unreadable|refused|differs  with desktop=web-agent|web-user: the page was not opened because of
//                         its certificate; webcertpage=1 the page before is still shown, webcertlong=1 a long address,
//                         webcertagain=opens the page opens when the person tries again
//   unread=1              with dialog=web-certificate…: the certificates accepted before could not be read
//   agent=newwarnings     the agent of the third tab was launched with the warnings of its CLI's preparation (with
//                         agentcli=codex|opencode|pi|grok|antigravity)
//   agenterror=1          the Copilot tab (tab=3) fails to start with a long error
//   agenterror=notloggedin|missing|outside  the Copilot tab (tab=3) is refused: its CLI is not logged in on the core,
//                         not installed, or found only outside the core's search path
//   agent=waiting         the Copilot tab (tab=3) is an interactive launch waiting for the user's first prompt
//   agent=warnings        the agent of the Claude Code tab (tab=2) was launched with two warnings of its preparation
//                         (agent=waiting,warnings: both)
//   cd=1                  the agent of the Claude Code tab (tab=2) moved to another, long directory with its CLI's `/cd`
//   agentend=clean|failed|signal|lost|gone  the program of the Claude Code tab ended by itself: cleanly (the tab
//                         closes) or not (the tab stays and says how). With tab=2 the user was looking at it; with
//                         another tab, or a view over the terminals, a notification says it
//   filters=open|closed   the audit's "More filters" shown or folded (folded without it)
//   outcome=ok|failed|refused|held  with view=audit: that outcome chosen in the filter
//   auditset=first|all|range|cluster|session  with view=audit: filters in effect. first: an agent, a server and the last
//                         hour; all: those and every one behind "More filters"; range: an exact range, its end unreadable
//                         to the page (it ends before it begins); cluster: the records about a cluster; session: as the
//                         Audit action of a session opens it; tunnel: the records of the tunnels of web panels; placed: the
//                         placements of clusters and accounts
//   auditplaces=1         the registry has the cluster and the account of the audit's records (with view=audit it has)
//   auditcheck=broken|unread  with view=audit: the check of the log found a changed record, or could not read the log
//   empty=1               no session, no agent, no incident, an empty audit log
//   status=network        a failed login renewal in the status bar
//   dialog=rdp-unknown|rdp-unknown-entra|rdp-changed|rdp-changed-entra-first|rdp-changed-entra-other|rdp-vouched|rdp-password  a question of an RDP connection (a certificate, the password)
//   dialog=rdp-entra|rdp-entra-agent  the sign-in with a Microsoft Entra account, of the person or of an agent;
//                         entrareturns=itself: the browser hands its last address over, until the person asks to paste it;
//                         entrawin=open|browser|finishing: Microsoft's window is open, the sign-in is in the browser, or it has answered; entrabusy=1: it is open for
//                         another question
//   desktop=agent|user|closed  the desktop of the RDP session ai-win-app01 in a tab of its own, shown: the agents have
//                         control, the user has control, or the session has just ended
//   ps=idle|busy|not_started|starting|ended|no_drive|not_answering|empty|error  with desktop=agent|user|closed: the PowerShell of
//                         that session is shown, in this state (powershell-mock.ts); without it the rows of the sessions
//                         panel show a busy one and one that was not started
//   psdo=start|open|password  what is pressed there: a new PowerShell, the start of one that does not run, the password
//   psrefuse=<kind>, psdetail=<text>, pslimit=<n>  what the core refuses the person's actions with; how many commands an answer has at most,
//                         whatever is asked for (the core's limit of text)
//   holds=cluster|clusters   a kubectl command on a production cluster whose context may have moved; a line that deletes on
//                         a cluster PartnerIT does not know and on an AWS account
//   turn=held|calm|tab    a password question that went away while its answer was typed; one that waits while the person
//                         types, offered in a notification, in the dialog connect= has open, or shown on its tab
//   settling=1            the buttons that approve look as they do in the moment before they take a press
//   unseen=1              with a held command, handover= or dialog=web-ask: the agent's texts have characters that are not
//                         seen or turn the direction of the text, and are long
//   heldmsg=…, incprompt=1  a message to an agent that was not sent: held-messages-mock.ts lists them; with holds=1 beside a command
//   holds=menu            the entry of a server's menu, held (menu-enter, menu-answer, menu-unread, menu-hidden, menu-several, menu-long, menu-console: its other kinds); appliance=1 the session that shows the menu, in a tab of its own (tab=last)
//   auditmenu=1           with view=audit: the held commands are answers to a menu
//   release=0.3.5         the version the window and an installation name
//   holds=rdp             one command held from an RDP session
//   holds=secret          a held command with a secret in it (its original: incevidence=); inccommands=1: the incidents of
//                         commands with a secret, one for each thing that became of them; incissues=1: a secret in the
//                         text of an issue, written by the person and by an agent
//   dialog=vnc-password|vnc-via|vnc-apple  the password question of a VNC connection: direct, through an SSH tunnel, or
//                         an Apple Remote Desktop server with the macOS account the agent named
//   endcode=<code>        with desktop=closed: only the view ends, with this code; the session stays on the list
//   desktop=vnc-agent|vnc-user|vnc-closed  the desktop of the tunnelled VNC session ai-build-01-vnc-5901 in a tab
//   scroll=vnc            with panel=sessions: the panel scrolled to its first VNC row
//   scroll=tunnel         with panel=sessions: the panel scrolled to the tunnel whose VNC session is not there yet
//   dialog=disconnect-vnc|takeover-vnc  with the sessions panel: the Disconnect confirmation of the tunnelled VNC session,
//                         or handing it to an agent
//   holds=vnc             one command held from a VNC session
//   desktop=web-agent|web-user|web-closed  the page of the web session ai-web-admin-example-test in a tab: the agents
//                         drive the browser, the user has control, or the session has just ended
//   desktop=web-tabs|web-select|web-dialog|web-prompt|web-asked  the page with three tabs (user's control), with the
//                         window's list of the page's drop-down open, with a confirm dialog of the page (user's
//                         control), with a prompt dialog (the agents drive), with the agent's request done in the page
//   dialog=web-origin|web-origin-agent|web-certificate|web-certificate-changed|web-certificate-differs|web-password|web-code|web-auth|web-ask
//                         a question of a web session
//   dialog=web-file|web-files|web-download  the page's file chooser (one file, several) and a download the page started
//   files=chosen|sending|failed  with dialog=web-file(s): files named, the first being sent, or one refused as too large
//   webclip=copy-large|copy-unavailable|paste-large   with desktop=web-user: a copy in the page, or a paste into it,
//                         that failed (over the size limit, or this computer's clipboard could not be written)
//   desktop=web-downloads the page with four kept downloads: not saved, being saved, saved, refused (already there);
//                         save=1 saves the first through the system's save dialog (answered at once)
//   display=tab|disconnected|here|ended  the display session of the Claude Code conversation in a tab: running, refused while
//                         its Windows session is disconnected, or just ended (panel=sessions lists both display sessions)
//   windows=none          with display=tab: no program has a window on that display; the event `preview-window` opens one
//   clones=1              two more sessions, to cloned machines that report one name
//   display=window|window-disconnected|window-ended  the page of a separate window of that display session
//   cores=windows         the local core and a Windows computer linked over WSS, in use (with display=disconnected or
//                         window-disconnected: its display session is disconnected, and the window can open the Windows
//                         session over Remote Desktop)
//   winsession=confirm|opening|logon-<held>|password|certificate|waiting|held|closed-<reason>|error-unreachable|error-auth|
//              error-not_needed|error-logon_held
//                         with cores=windows and a disconnected display: the question before opening the Windows session,
//                         the opening (until Cancel is pressed), the opening held by a dialog of Windows while another
//                         account is signed in (`session_busy`, `session_contention`, `reconnection`,
//                         `disconnect_refused`; until Cancel), its RDP password or certificate question, open with the picture not back yet,
//                         open with the picture back, closed by itself (`no_display_sessions`, `core_unreachable`,
//                         `core_removed`, `connection_ended`), or refused (Remote Desktop unreachable, the password not
//                         accepted, no display session waiting, the logon still held by another account's sign-in)
//   browser=missing       no Chromium-family browser is installed (the sessions panel says so)
//   scroll=web            with panel=sessions: the panel scrolled to the web row
//   dialog=disconnect-web with the sessions panel: the Disconnect confirmation of the web session
//   holds=web             one click on a web page held, with the picture of the element
//   tools=audit_locked|audit_unwritable|store_locked|other|starting  the application's tools did not start, for that
//                         reason (the band under the top bar), or are still starting (nothing is shown)
//   toolsretry=busy|fail|refused|ok  with tools=<reason>: Try again pressed; it runs on, fails again, is refused (no
//                         login) or starts the tools (the band goes away)
//   toolsdetail=open      with tools=<reason>: the technical details unfolded
//   auditlog=disk_full|read_only|io_error|log_changed  the tools run and their audit log cannot be written (with toolsretry
//                         and toolsdetail as above)
//   agenterror=tools      the Copilot tab (tab=3) is refused because the tools did not start
//   theme=<slug>          the window runs on an Omarchy desktop whose theme is <slug>, one of omarchy-themes.json
//                         (tokyo-night, catppuccin-latte, gruvbox, rose-pine, legacy-ansi), and follows it
//   themeoff=1            with theme=<slug>: following the theme is switched off (the window's own colours)
//   screen=core-setup     no core was found and none is registered: the registration of a core
//   setup=choose-missing|local-missing|wss|wss-filled|wss-errors|wss-wrong|pairing|ssh|ssh-warn  with
//                         screen=core-setup (or dialog=core-add): Continue with nothing chosen, "this computer" with no
//                         core found, the WSS step empty, filled, sent empty, refused (wrong code), pairing (no answer
//                         yet), the SSH step, and the SSH step with both forwardings on (ssh-folded: with its disclosure folded)
//   cores=twins           the web and the SSH entry lead to one core, the web one in use when active=wss
//   cores=twins-local     the web entry leads to this computer's own core
//   cores=left            the logout did not reach the WSS core (with screen=login&notice=logout_incomplete;
//                         logoutagain=fail: it cannot be linked either)
//   cores=one|many|remote|none  the list of cores (fixtures.ts `coresView`; default one: the local core)
//   askcore=wss           the questions and holds of dialog=… and holds=… are the WSS core's, not the active core's; the
//                         WSS core has lists of its own (an unguarded Claude Code launch, the RDP desktop ai-win-app01
//                         under the person's control, a display session), which its tabs of coretabs=1 show
//   coretabs=1            with cores=many: three more tabs on the other core (a terminal, a Claude Code agent and the RDP
//                         desktop ai-win-app01),
//                         which keep their core whichever core is active
//   active=wss            with cores=many: the WSS core is the active one (its own lists; the local core's tabs stay)
//   sso=signing|signing-through|signed|failed  the single sign-on of the active core (`delegation` of its row of the list
//                         of cores); failed takes ssocode=<code> (default sso_no_signed_in_core)
//   ssoother=signing|signed|failed  the same for the first core that is not the active one (with cores=many)
//   linkdown=wss          with cores=many: the link to the WSS core broke and is being linked again
//   link=<code>           the link to the core in use failed with this code (`cores.link.<code>`)
//   dialog=cores          the settings opened at the list of cores (as the core indicator of the status bar opens them)
//   dialog=core-add|core-remove|core-remove-force|core-repair  over the list of cores: adding a core, the question
//                         before removing the WSS core, the second question when it cannot be reached (also with
//                         unpair=fail), and pairing the core in use again (with cores=remote&link=untrusted_certificate)
//   coremenu=<transport>  with dialog=cores: the menu of that core's row, open
//   coredetails=<transport>|all  with dialog=cores: the closed part of that core's row (or of every row), unfolded
//   unpair=fail|stopped   removing a core without force is refused: the core cannot be reached, or it does not run
//   removerow=rdp         with dialog=core-remove…: the RDP core is the one to remove (with cores=rdp)
//   forced=slow           with dialog=core-remove-force: "Remove anyway" pressed, and still going on
//   link=reconnecting     on the workspace: the link broke and the window links it again (try 3, 8 s pause); the
//                         terminals and views are marked, the band counts down
//   link=core_link_taken_over  with screen=core-failed: another window took the core over
//   refused=1             the core refused three steps while no window was attached (`core-refused-steps`)
//   refused=local         the steps refused in the opt-in local-browser mode: a call while no window was attached, a
//                         file of the session, a connection of its browser (not public), a host question
//   webplace=local        the web session's browser runs on this computer (its row and its tab say so; with
//                         link=reconnecting the row says the agents' calls are refused until the link is back)
//   weblocal=wss          the WSS core's web pages open in a browser on this computer (its switch is on)
//   dialog=web-host       a session whose browser runs on this computer asks for a host outside its allowed sites
//   dialog=link-hostkey|link-password|link-passphrase|link-code|link-confirm|link-other  a question of ssh while the
//                         window links the SSH core (`ssh-link-prompt`), on any screen
//   linknotice=1          ssh says a security key waits for a touch (`ssh-link-notice`): shown on the starting screen,
//                         in the registration while it links (setup=ssh-link) and in the band of link=reconnecting
//   setup=ssh-link        with screen=core-setup (or dialog=core-add): the SSH step sent; the window links the core and
//                         does not answer in the preview
//   cores=ssh             the SSH core is in use and forwards the SSH agent (the settings' row warns)
//   x11=forwarded|nodisplay|nodisplay-trusted  with cores=ssh: the SSH core forwards X11 (untrusted; trusted with
//                         -trusted) and its link says whether a display came; nodisplay… also sends `core-x11-notice`
//   dialog=core-forwarding  with cores=ssh: the forwarding dialog of the SSH core; relink=1 saves a change in it, so the
//                         row offers to link again
//   pick=cancel           the system's file dialogs are cancelled (they choose at once otherwise)
//   quality=1|slow        the link's measurements (`link_quality`): a good link, or a slow one whose pictures are at a
//                         coarse level (`coarse`), shown at the foot of a desktop view
//   cores=rdp             the local core in use, the WSS core and a linked core on a Windows computer over RDP
//   setup=rdp|rdp-errors|rdp-link  with screen=core-setup (or dialog=core-add): the RDP step empty, sent empty, or
//                         filled and sent: the window links the core and its RDP link asks for the certificate
//                         (rdplink=password: for the password) over the form
//   setup=install-<state> with screen=core-setup (or dialog=core-add): the installation of partnerit-core on the computer
//                         of the core being added (CoreInstall.vue). SSH (deploy@build-01.example.test): probing (the
//                         quiet check runs), login (the quiet login was refused), login-asking (the login that may ask,
//                         with ssh's password question), unreachable (no SSH, Remote Desktop answers), question (no
//                         administrator's rights), question-missing (Continue with nothing chosen), question-unknown
//                         (sudo without a group; an administrator's login chosen), plan (an older core, the repository
//                         route), plan-user (Change… to this account only), file (neither side online: the person's
//                         file), file-unverified (a file chosen, no checksum file), instructions (glibc too old),
//                         file-unsigned (the checksum file has no signature beside it), unsigned, bad-signature (the
//                         release's checksum file), untrusted (sudo is not certainly the system's),
//                         running, sudo, su (the password question in the run), done, failed, shadowed, cancelled.
//                         RDP (tester on win11.example.test): rdp-check, rdp-password (the sign-in's password question),
//                         rdp-question (an account without rights; an administrator's account typed), rdp-plan,
//                         rdp-consent (an administrator's session that UAC does not elevate), rdp-done (installed for
//                         the account, "Add the core" offered), rdp-logon-ended (Windows ends the first sign-in's
//                         session at once; Sign in again works), rdp-start-failed and
//                         rdp-run-start-failed (PowerShell does not start in the session, at the check and in the run;
//                         startcode=<code>, rdp_shell_not_answering by default). Without such a scenario the
//                         quiet check finds the right core and the core is added as before
//   dialog=core-stop      with cores=many or rdp: the question before "End all and stop" of the WSS core;
//                         stop=refused: the core refuses it (another window is linked to it); stop=done: it is
//                         confirmed, so the row shows the stopped core
//   link=core_link_stopped  with screen=core-failed: the core stopped
//   takenby=window|transport|none  with link=core_link_taken_over: the core named only the other window, only how it
//                         is linked, or neither (`?`); by default both
//   update=…, upddialog=…, coreupd=…  the update check and the update dialogs: updates-mock.ts lists them
//   linkupdate=core|window|none  with link=version_mismatch: the side the core named as too old (default core); none:
//                         the failure names no side
//   corever=<version>     the linked core in use reports this version of PartnerIT in its welcome (the core button's tooltip)
//   slowstart=1           the window's start waits for the event `preview-start-on`: a view can be opened before it ends (job-wofv)
//   corecaps=old          the linked core in use lists its capabilities without `issues_list` (job-q38c): too old for issues
//   setup=ssh-link-compatible  as setup=ssh-link, and the quiet check found partnerit-core 0.2.8 there, another version
//                         than the window's that can link with it, so it is used as is
import { pressInRowMenu } from '../selftest-menu'
import { emit } from './emit'
import { mockIPC } from '@tauri-apps/api/mocks'
import { tabWindowsPreview } from './tab-windows-mock'
import { createApp, nextTick } from 'vue'
import App from '../App.vue'
import { audit, openAudit, outcomeOf } from '../audit'
import type { AgentActivity, AgentCli, AgentEnded, AgentView, AppState, AuditFilter, CoreRow, EndedHoldView, HoldView, Incident, InstallOutcome, InstallPlan, InstallProbe, PromptsView, RdpInput, RdpQuestion, SessionRow, SshLinkQuestion, SyncView, ToolsStatus, VncQuestion, WebQuestion, WorkModeState } from '../api'
import { services } from '../services'
import { setShownCore, shownCore } from '../api'
import { itemKey } from '../cores'
import { forceFallback, forceMissing, type Feature } from '../features'
import { setupI18n } from '../i18n'
import { trackInputModality } from '../input-modality'
import { trackTyping } from '../typing'
import { dropBrowserDefaults } from '../webview-defaults'
import { turn } from '../question-turn'
import { openAgentTab, openDesktopTab, openPersonView, openSessionTab, workspace, activate, searchTerminal } from '../workspace'
import { openSide, showView, ui } from '../panels'
import { downloadKey, files as fileStore, transferKey } from '../files'
import DisplayWindow from '../components/DisplayWindow.vue'
import { DISPLAY_PLACE_EVENT, type DisplayView } from '../api'
import { focusActiveTerminal, naming, nameTab, openTab, openViewTab, showBeside, split, stripTabs, type ViewName } from '../workspace'
import { VIEW_ENTRY } from '../tab-name'
import { vTip } from '../tooltip'
import '../style.css'
import * as D from './desktop-mock'
import * as F from './fixtures'
import { kbPreview } from './kb-mock'
import { accessPreview } from './access-mock'
import { consolePreview, holdConsole } from './console-mock'
import { targetsPreview } from './targets-mock'
import { issuesPreview } from './issues-mock'
import { heldMessagesPreview } from './held-messages-mock'
import { powershellPreview } from './powershell-mock'
import { updatesPreview } from './updates-mock'
import { outsideView, workspacesPreview } from './workspaces-mock'
import OMARCHY_THEMES from './omarchy-themes.json'
import type { DesktopPalette } from '../desktop-theme'

const q = new URLSearchParams(location.search)
if (q.get('fallback') === '1') forceFallback()
if (q.get('fallback') === '1') {
  // No WebGL either: the terminal keeps xterm's own renderer (terminal-session.ts).
  const real = HTMLCanvasElement.prototype.getContext as (this: HTMLCanvasElement, kind: string, options?: unknown) => RenderingContext | null
  HTMLCanvasElement.prototype.getContext = function (this: HTMLCanvasElement, kind: string, options?: unknown) {
    return kind === 'webgl2' ? null : real.call(this, kind, options)
  } as typeof HTMLCanvasElement.prototype.getContext
}
if (q.get('missing')) forceMissing(q.get('missing')!.split(',') as Feature[])

const screen = q.get('screen') ?? 'workspace'
const dialog = q.get('dialog')
// The time left to answer each timed question, as a core sends it (`answerWithinMs`, job-7sat): a password asked a
// moment ago, a host key that has waited, the 5 minutes of a desktop or web question, the long wait of an agent's
// question to the person. answerms=<ms> gives every question that time instead (answerms=8000: the last seconds),
// answerms=none no limit.
const answerMs = q.get('answerms')
const within = (normal: number): number | null => (answerMs === 'none' ? null : answerMs && Number.isFinite(Number(answerMs)) ? Number(answerMs) : normal)
for (const x of Object.values(F.questions)) x.answerWithinMs = within(x.host_key ? 47_000 : 112_000)
for (const x of Object.values(F.rdpQuestions)) x.answerWithinMs = within(4 * 60_000 + 10_000)
for (const x of Object.values(F.vncQuestions)) x.answerWithinMs = within(4 * 60_000 + 10_000)
for (const x of Object.values(F.webQuestions)) x.answerWithinMs = within(x.kind === 'ask_user' ? 14 * 60_000 + 20_000 : 4 * 60_000 + 10_000)
for (const x of Object.values(F.linkQuestions)) x.answerWithinMs = within(112_000)
const toast = q.get('toast')
const empty = q.get('empty') === '1'
let endedHolds: EndedHoldView[] = q.get('ended') === '1' ? F.endedHolds : []
/** The hold `id` stops waiting: as in the core, the page gets its end before the list without it. */
function endHold(id: unknown, state: EndedHoldView['state'], reason: EndedHoldView['reason']): void {
  const h = holds.find((x) => x.id === id)
  if (!h) throw { code: 'approval_not_found' }
  endedHolds = [{ id: h.id, command: h.command, menu: h.menu, origin: h.origin, conversation: h.conversation, asker: h.asker, state, reason, ended_ms: Date.now() }, ...endedHolds].slice(0, 20)
  holds = holds.filter((x) => x !== h)
  void emit('approvals-ended', endedHolds, askCore ?? undefined)
  void emit('approvals', holds, askCore ?? undefined)
}
/** The oldest hold has ended, and the page does not know yet: the next decision on it comes too late. */
function endHoldUnseen(): void {
  const h = holds[0]
  endedHolds = [{ id: h.id, command: h.command, menu: h.menu, origin: h.origin, conversation: h.conversation, asker: h.asker, state: 'timed_out', reason: 'no_answer', ended_ms: Date.now() }, ...endedHolds]
  holds = holds.slice(1)
}
let holdNumber = 0
async function endsMany(): Promise<void> {
  holds = [1, 2, 3, 4, 5].map((n) => ({ ...F.hold, id: `hold-many-${n}`, command: `rm -rf releases/2026-11-0${n}` }))
  void emit('approvals', holds, askCore ?? undefined)
  await new Promise((r) => setTimeout(r, 100))
  for (const h of [...holds]) endHold(h.id, 'cancelled', 'agent_ended')
}
let holds: HoldView[] =
  q.get('holds') === 'rdp'
    ? [F.holdRdp]
    : q.get('holds') === 'vnc'
      ? [F.holdVnc]
      : q.get('holds') === 'web'
        ? [F.holdWeb]
      : q.get('holds') === 'console'
        ? [holdConsole]
      : F.holdMenus[q.get('holds') ?? '']
        ? [F.holdMenus[q.get('holds')!]]
      : q.get('holds') === 'cluster'
        ? [F.holdCluster]
      : q.get('holds') === 'clusters'
        ? [F.holdClusters]
      : q.get('holds') === 'shell'
        ? [F.holdShell]
      : q.get('holds') === 'secret'
        ? [F.holdSecret]
      : q.get('holds') === '2' ? [F.hold, F.hold2] : q.get('holds') === '1' || (((q.get('panel') === 'approvals' && !q.get('heldmsg')) || toast === 'hold') && q.get('holds') !== '0') ? [F.hold] : []
const desktopParam = q.get('desktop')
/** display=…: a display session in a tab (tab, disconnected, ended) or in a separate window (window-…). */
const displayParam = q.get('display')
const displayWindow = displayParam?.startsWith('window') ?? false
const displayState = displayWindow ? (displayParam!.slice(7) || 'running') : (displayParam ?? '')
/** Its picture is away: the Windows session is disconnected, or the PartnerIT window is open on that desktop. */
const displayAway = displayState === 'disconnected' ? displayState : displayState === 'here' ? 'window_here' : null
let displays: DisplayView[] = empty
  ? []
  : F.displays.map((v) => (v.name === F.DISPLAY_AGENT && displayAway ? { ...v, state: displayAway } : v.name === F.DISPLAY_AGENT && q.get('windows') === 'none' ? { ...v, windows: 'none' as const, programs: [] } : v))
/** programs=running|left|kept  programs of the Claude Code agent with a window: they run beside it, it has ended and they
 *  wait for the person's answer, or the person left them running. progerr=1 refuses the answer. */
const programsParam = q.get('programs')
const RUNNING = [{ program: 'gimp', terminal: null }, { program: 'python3', terminal: 'term-display-1' }]
const left = (kept: boolean) => ({ cli: 'claude' as const, conversation: 'conv-demo-0001', ended_ms: Date.now() - 2 * 60_000, kept })
if (programsParam)
  displays = displays.map((v) => (v.name !== F.DISPLAY_AGENT ? v : { ...v, running: RUNNING, ...(programsParam === 'running' ? {} : { left: left(programsParam === 'kept'), ...(programsParam === 'kept' ? { owner: 'person' as const, conversation: null } : {}) }) }))
window.addEventListener('preview-window', () => {
  displays = displays.map((v) => ({ ...v, windows: 'some' as const }))
  void emit('display_sessions', displays)
})
/** winsession=…: the Windows session of a WSS core opened over Remote Desktop (see the head of this file). */
const winParam = q.get('winsession') ?? ''
/** The window's setting of the core chosen last per host (`connect_core_get`, `connect_core_set`). */
const connectCores = new Map<string, string>()
/** The window's setting of the agent started last per core (`agent_choice_get`, `agent_choice_set`). */
const agentChoices = new Map<string, { cli: string; directory: string }>()
/** The window's setting of the system's notifications (`approval_notifications_get`, `approval_notifications_set`). */
let approvalNotifications = q.get('notices') === 'off' ? 'off' : 'on'
let winState: 'opening' | 'open' | 'closed' = 'closed'
/** Answers the RDP question of the opening: the person's choice. */
let winAnswer: ((choice: string) => void) | null = null
/** Ends the opening of winsession=opening, which waits for Cancel. */
let winCancel: (() => void) | null = null
/** The computer and port the window names in every state of the connection (the WSS target's host, port 3389). */
const WIN_TARGET = { host: 'win11.example.test', port: 3389 }
const WIN_ERRORS: Record<string, { code: string; data: Record<string, unknown> }> = {
  unreachable: {
    code: 'windows_session_rdp_unreachable',
    data: {
      host: 'win11.example.test',
      port: 3389,
      detail: 'the Remote Desktop port win11.example.test:3389 does not answer (connection refused): Windows Home has no Remote Desktop, and on Windows Pro it may be switched off or blocked by a firewall; log on at the computer and unlock the session there',
    },
  },
  auth: { code: 'rdp_auth_failed', data: { detail: 'the logon was refused' } },
  not_needed: { code: 'windows_session_not_needed', data: { detail: 'no display session of this core waits for its Windows session: none is disconnected or locked' } },
  logon_held: {
    code: 'rdp_logon_held',
    data: { detail: 'the Windows session did not finish its logon: another account is signed in on the Windows computer, and Windows shows its Session Busy dialog' },
  },
}
/** The errors that end an opening already announced (the others refuse it before it starts). */
const WIN_LATE_ERRORS = new Set(['windows_session_rdp_unreachable', 'rdp_logon_held'])
/** winsession=logon-<held>: the English text the window sends with each dialog (LogonNotice::message). */
const WIN_HELD_DETAIL: Record<string, string> = {
  session_busy: 'another account is signed in on the Windows computer, and Windows shows its Session Busy dialog: it is asking that account to let the session go',
  session_contention: "another account is signed in on the Windows computer, and Windows shows its Session Contention dialog in this connection's session",
  reconnection: "Windows shows its Session Reconnection dialog in this connection's session; the logon waits for an answer there",
  disconnect_refused: 'the account signed in on the Windows computer refused to let its session go (Windows shows its Disconnection Refused dialog)',
}
function winPublish(core: string, s: { state: 'opening' | 'open' | 'closed'; reason?: string; detail?: string | null; held?: string }): void {
  winState = s.state
  void emit('windows-session', { ...s, ...WIN_TARGET }, core)
}
function setDisplayState(state: DisplayView['state'], core: string): void {
  displays = displays.map((v) => (v.name === F.DISPLAY_AGENT ? { ...v, state } : v))
  void emit('display_sessions', displays, core)
}
/** The desktop shown with desktop=…: the RDP session ai-win-app01, or with vnc-… the tunnelled VNC session. */
const shownDesktop = desktopParam?.startsWith('vnc-')
  ? { kind: 'vnc' as const, name: 'ai-build-01-vnc-5901', state: desktopParam.slice(4) }
  : desktopParam?.startsWith('web-')
    ? { kind: 'web' as const, name: F.WEB_NAME, state: desktopParam.slice(4) }
    : { kind: 'rdp' as const, name: 'ai-win-app01', state: desktopParam }
/** The page states in which the user has control of the web session. */
const WEB_USER = ['user', 'tabs', 'select', 'dialog', 'asked', 'prompt-other', 'prompt-unknown']
const userControl = shownDesktop.state === 'user' || (shownDesktop.kind === 'web' && WEB_USER.includes(shownDesktop.state ?? ''))
let sessions: SessionRow[] = empty ? [] : q.get('control') ? structuredClone(F.controlRows[q.get('control')!]) : [...structuredClone(F.sessions), structuredClone(F.webRow)]
if (q.get('appliance')) sessions.unshift(structuredClone(F.applianceRow))
if (q.get('webplace') === 'local') for (const s of sessions) if (s.kind === 'web' && s.web) s.web.placement = 'local'
if (shownDesktop.kind === 'web') {
  const web = sessions.find((s) => s.kind === 'web')!.web!
  if (shownDesktop.state === 'tabs') web.tabs = [...web.tabs, ...structuredClone(F.webMoreTabs)]
  if (shownDesktop.state === 'dialog') web.dialog = { ...F.webDialogs.confirm }
  if (shownDesktop.state === 'prompt') web.dialog = { ...F.webDialogs.prompt }
  if (shownDesktop.state?.startsWith('prompt-')) {
    web.tabs = [...web.tabs, F.webOtherTab]
    web.dialog = { ...F.webDialogs.other, ...(shownDesktop.state === 'prompt-other' ? { number: 7, origin: 'https://news.example.net' } : {}) }
  }
}
/** The certificate of the page was not accepted (webcert=<reason>): the tab is empty, or with webcertpage=1 still shows the page before. */
const webCertificate = q.get('webcert')
if (webCertificate) {
  const web = sessions.find((s) => s.kind === 'web')!.web!
  const long = q.get('webcertlong') === '1' ? 'management/interfaces/very-long-path-without-spaces/overview' : ''
  web.certificate_refused = { origin: 'https://ups-02.example.test:8443', url: `https://ups-02.example.test:8443/${long}`, error: webCertificate === 'differs' ? 'ERR_CERT_DIFFERS_FROM_CHECK' : 'ERR_CERT_AUTHORITY_INVALID', reason: webCertificate }
  if (q.get('webcertpage') !== '1') {
    Object.assign(web, { url: 'about:blank', title: '' })
    web.tabs = web.tabs.map((x) => (x.current ? { ...x, url: 'about:blank', title: '' } : x))
  }
}
/** Whether a Chromium-family browser is found (`browser=missing`: none). */
const browserMissing = q.get('browser') === 'missing'
let webPrompts: WebQuestion[] =
  dialog?.startsWith('web-') && F.webQuestions[dialog.slice(4)]
    ? [F.webQuestions[dialog.slice(4)]]
    : shownDesktop.kind === 'web' && shownDesktop.state === 'asked'
      ? [F.webQuestions.ask]
      : []
// The user has taken control of the session whose desktop is shown.
if (userControl)
  sessions = sessions.map((s) => (s.kind === shownDesktop.kind && s.name === shownDesktop.name ? { ...s, state: 'PAUSED', paused: { by: F.ACCOUNT, since_ms: Date.now() - 45_000 } } : s))
// unread=1 with a certificate's question: the core could not read the certificates accepted before.
if (q.get('unread') === '1') webPrompts = webPrompts.map((x) => ({ ...x, known_unread: true }))
// tunnel=1: the site of the question is reached through a tunnel that ends elsewhere than its address says.
if (q.get('tunnel') === '1') webPrompts = webPrompts.map((x) => ({ ...x, tunnel: { kind: 'ssh', through: 'ops@bastion.example.test:22', remote: 'localhost:8443' } }))
let rdpPrompts: RdpQuestion[] = dialog?.startsWith('rdp-') && F.rdpQuestions[dialog.slice(4)] ? [F.rdpQuestions[dialog.slice(4)]] : []
let entraReturns = q.get('entrareturns') === 'itself' ? 'itself' : 'paste'
let linkPrompts: SshLinkQuestion[] = dialog?.startsWith('link-') && F.linkQuestions[dialog.slice(5)] ? [F.linkQuestions[dialog.slice(5)]] : []
let vncPrompts: VncQuestion[] =dialog?.startsWith('vnc-') && F.vncQuestions[dialog.slice(4)] ? [F.vncQuestions[dialog.slice(4)]] : []
/** The CLI of the third tab (`agentcli=`). */
const thirdCli: AgentCli = (['codex', 'opencode', 'pi', 'grok', 'antigravity'] as const).find((c) => c === q.get('agentcli')) ?? 'copilot'
/** Decided once: the core holds the original text no more, also after the decision is taken back. */
const decidedOnce = new Set<string>()
/** incmore=<n>: the first incident is the summary of a result with n more secrets. */
const more = Number(q.get('incmore') ?? 0)
let incidents: Incident[] = empty
  ? []
  : structuredClone(q.get('incissues') === '1' ? F.incidentsOfIssues : q.get('inccommands') === '1' || q.get('holds') === 'secret' ? F.incidentsOfCommands : q.get('incquiet') === '1' ? [F.incidents[0], ...F.incidentsWithFormat.filter((i) => i.format === 'invalid')] : q.get('incformat') === 'all' ? [...F.incidents.slice(0, 1), ...F.incidentsWithFormat, ...F.incidents.slice(1)] : F.incidents).map((i) =>
      i.cli === 'copilot' && thirdCli !== 'copilot'
        ? { ...i, cli: thirdCli, route: `${thirdCli}_tool`, location: { ...i.location, origin: { ...i.location.origin, cli: thirdCli } } }
        : i,
    )
const heldMessagesMock = heldMessagesPreview(q)
incidents = [...heldMessagesMock.incidents, ...incidents]
if (more) incidents = incidents.map((i, k) => (k === 1 ? { ...i, more_secrets: more, occurrences: more, excerpt: undefined, excerpt_missing: 'too_many' } : i))
const agentParam = new Set((q.get('agent') ?? '').split(','))
/** team=claude:working,codex:done: one agent of each CLI, after a terminal and before another one, with what it does and the title it gives. */
const team = (q.get('team') ?? '').split(',').filter(Boolean).map((x) => x.split(':') as [AgentCli, AgentActivity['state'] | 'held'])
let agents: AgentView[] = empty
  ? []
  : team.length
    ? team.map(([cli]) => ({ ...F.agents[0], cli, terminal: `term-team-${cli}`, conversation: `conv-team-${cli}`, directory: F.TEAM[cli].directory, current_directory: F.TEAM[cli].directory }))
    : F.agents.map((a) => {
      if (a.cli === 'copilot' && thirdCli !== 'copilot') a = { ...a, cli: thirdCli, prompts: thirdCli !== 'antigravity' }
      if (a.terminal === 'term-agent-2' && agentParam.has('newwarnings')) a = { ...a, launch_warnings: [...(F.NEW_CLI_WARNINGS[thirdCli] ?? [])] }
      if (a.terminal === 'term-agent-2' && agentParam.has('projectwarnings')) a = { ...a, launch_warnings: [...(F.PROJECT_WARNINGS[thirdCli] ?? [])] }
      if (a.cli === 'claude' && q.get('cd') === '1') a = { ...a, current_directory: F.MOVED_DIRECTORY }
      if (a.cli === 'claude' && agentParam.has('warnings')) a = { ...a, launch_warnings: [...F.LAUNCH_WARNINGS] }
      if (a.terminal === 'term-agent-2' && agentParam.has('waiting')) a = { ...a, ...(thirdCli === 'antigravity' ? F.waitingAntigravity : F.waitingCopilot) }
      if (a.terminal === 'term-agent-2' && agentParam.has('noprompts')) a = { ...a, ...F.uncheckedPrompts }
      return a
    })
// tabset=…,claude-long: an agent whose directory has a long name, which is its tab's title.
const longAgent = agents.find((a) => a.cli === 'claude')
if (longAgent && q.get('tabset')?.includes('claude-long')) agents.push({ ...longAgent, terminal: 'term-agent-long', conversation: 'conv-demo-long', directory: '/home/operator/projects/customer-portal-backend', current_directory: '/home/operator/projects/customer-portal-backend' })
/** How many more times the next answered text question is asked again (what ssh does after a wrong password). */
let askAgain = dialog === 'again' ? 1 : 0
const standalone = q.get('mode') === 'standalone'
const pinned = q.get('pinned') === '1' || q.get('pinned') === 'core'
/** The Omarchy theme of theme=<slug> (desktop-theme.ts), and whether the window follows it. */
const themeSlug = q.get('theme')
const themeFixture = themeSlug ? (OMARCHY_THEMES as Record<string, { mode: string; colors: Record<string, string> }>)[themeSlug] : undefined
if (themeSlug && !themeFixture) console.warn(`preview: no Omarchy theme fixture ${themeSlug}`)
const themeSettings = { detected: Boolean(themeFixture), enabled: q.get('themeoff') !== '1' }
const themePalette = (): DesktopPalette | null =>
  themeFixture && themeSettings.enabled ? { source: 'omarchy', name: themeSlug, mode: themeFixture.mode === 'light' ? 'light' : 'dark', colors: { ...themeFixture.colors } } : null
const syncState = (standalone ? 'disabled' : (q.get('sync') ?? 'up_to_date')) as SyncView['state']
const workMode: WorkModeState = {
  value: screen === 'mode-choice' ? null : standalone ? 'standalone' : 'server',
  source: screen === 'mode-choice' ? 'none' : q.get('pinned') === 'core' ? 'core' : pinned ? 'environment' : 'file',
  editable: !pinned,
  error: q.get('modeerror') === '1' ? 'work_mode_env_invalid' : null,
}
/** The state of the application in the chosen work mode: the standalone mode has no account. */
// `account=long|longword`: the account has a long display name (fixtures.ts); without it the account has none.
const accountName = F.ACCOUNT_NAMES[q.get('account') ?? ''] ?? null
/** The list of cores, changed by the cores' commands as the window would change it. */
let coresList = F.coresView(screen === 'core-setup' ? 'none' : q.get('cores'))
if (q.get('active') === 'wss' && coresList.cores.some((c) => c.id === F.coreWss.id)) {
  coresList = { ...coresList, active: F.coreWss.id, cores: coresList.cores.map((c) => ({ ...c, active: c.id === F.coreWss.id })) }
}
/** corever=…, corecaps=old: what the linked core in use said in its welcome (job-q38c). */
const coreWelcome = {
  ...(q.get('corever') ? { version: q.get('corever')! } : {}),
  ...(q.get('corecaps') === 'old' ? { protocol: 1, min_protocol: 1, capabilities: ['core_ready', 'kb_systems', 'kb_hosts', 'workspaces_list'] } : {}),
}
if (Object.keys(coreWelcome).length)
  coresList.cores = coresList.cores.map((c) => (c.active && c.link?.state === 'linked' ? { ...c, link: { ...c.link, ...coreWelcome } } : c))
/** x11=…: the SSH core forwards X11, and its link says whether a display came (see the head of this file). */
const x11Param = q.get('x11')
const x11State = x11Param === 'forwarded' ? ('forwarded' as const) : ('no_display' as const)
if (x11Param)
  coresList.cores = coresList.cores.map((c) =>
    c.transport === 'ssh'
      ? { ...c, forward_x11: true, x11_trusted: x11Param.endsWith('trusted'), link: c.link?.state === 'linked' ? { ...c.link, x11: x11State } : c.link }
      : c,
  )
if (q.get('weblocal') === 'wss') coresList.cores = coresList.cores.map((c) => (c.id === F.coreWss.id ? { ...c, web_local: true } : c))
if (q.get('linkdown') === 'wss')
  coresList.cores = coresList.cores.map((c) =>
    c.id === F.coreWss.id ? { ...c, link: { state: 'failed', code: 'core_link_lost', detail: 'the link to the core ended', reconnect: { attempt: 2, retry_in_s: 6 } } } : c,
  )
/** The core whose questions and holds the preview shows (`askcore=wss`), else the active core. */
const askCore = q.get('askcore') === 'wss' ? F.coreWss.id : null
/** Whether a command about the lists of agents and sessions goes to the active core (no `coreId`, or its own). */
const ownLists = (args: Record<string, unknown>) => ((args.coreId as string | undefined) ?? coresList.active) === coresList.active
/** Whether a command about the questions goes to the core that asks (its `coreId`, else the active core). */
const asksHere = (args: Record<string, unknown>) => ((args.coreId as string | undefined) ?? coresList.active) === (askCore ?? coresList.active)
/** The single sign-on of the active core (`sso=`). */
const ssoParam = q.get('sso')
const delegationOfParam = (param: string | null): CoreRow['delegation'] =>
  param === 'signing'
    ? { state: 'signing_in', through: null, code: null }
    : param === 'signing-through'
      ? { state: 'signing_in', through: 'local', code: null }
      : param === 'signed'
        ? { state: 'signed_in', through: 'local', code: null }
        : param === 'failed'
          ? { state: 'failed', through: 'local', code: q.get('ssocode') ?? 'sso_no_signed_in_core' }
          : undefined
{
  const own = delegationOfParam(ssoParam)
  const other = delegationOfParam(q.get('ssoother'))
  const first = coresList.cores.find((c) => !c.active)
  coresList.cores = coresList.cores.map((c) => (c.active && own ? { ...c, delegation: own } : c === first && other ? { ...c, delegation: other } : c))
}
if (q.get('login') === 'through') {
  const others = coresList.cores.filter((c) => !c.active)
  coresList.cores = coresList.cores.map((c) =>
    c.active
      ? { ...c, login: { state: 'signed_in', name: 'Anna Example', through: others[0]?.id ?? null } }
      : c === others[0]
        ? { ...c, login: { state: 'signed_in', name: 'Anna Example', through: null } }
        : { ...c, login: { state: 'needs_login', revoked_copy: q.get('revokedcopy') } },
  )
}
const emitCores = () => void emit('cores-changed', coresList)
/** A link that failed (`link=<code>`), with an English detail as the window words it (fake hosts and versions). */
const LINK_DETAILS: Record<string, string> = {
  core_other_mode: 'the core works with the server https://other.example.test, the window with https://partnerit.example.test',
  version_mismatch:
    q.get('linkupdate') === 'window'
      ? 'the core is PartnerIT 0.4.0 and the window is PartnerIT 0.2.9; their link protocols (3 and 1) are not compatible: update the window'
      : 'the core is PartnerIT 0.2.8 and the window is PartnerIT 0.3.0; their link protocols (1 and 2) are not compatible: update the core',
  untrusted_certificate: 'the jumphost presented a certificate of another authority than the pinned one',
  core_link_lost: 'the link to the core ended',
  core_link_taken_over: 'another window (w-5f2c9a1e, over wss) took this core over',
  core_link_stopped: 'the core stopped',
  ssh_auth_failed: 'the jumphost did not accept the login: deploy@build-01.example.test: Permission denied (publickey,password).',
  ssh_host_key_failed: "the jumphost's host key was not accepted: Host key verification failed.",
  ssh_unreachable: 'ssh could not reach the jumphost: ssh: connect to host build-01.example.test port 2222: Connection refused',
  remote_core_missing: 'partnerit-core is not installed on the jumphost, or not on the path of its non-interactive logins: bash: line 1: partnerit-core: command not found',
  ssh_askpass_unavailable: "the window's endpoint for ssh's questions could not start: Address already in use (os error 98)",
  transport_off: 'this core does not accept links over SSH: its SSH switch is off (ssh = true in core.toml, or --ssh when it is started directly)',
}
const linkCode = q.get('link') ?? (screen === 'core-failed' ? 'core_link_lost' : null)
/** The other window of a takeover as the core named it (`takenby=`); `?` for what it did not say. */
const takenOver = () => {
  const by = q.get('takenby')
  return { window: by === 'transport' || by === 'none' ? '?' : 'w-5f2c9a1e', transport: by === 'window' || by === 'none' ? '?' : 'wss' }
}
const coreLink = (name: AppState['screen']): AppState['core'] | undefined =>
  linkCode === 'reconnecting'
    ? { state: 'failed', code: 'core_link_lost', detail: 'the link to the core ended', reconnect: { attempt: 3, retry_in_s: 8 } }
    : linkCode === 'core_link_taken_over'
      ? { state: 'failed', code: linkCode, detail: LINK_DETAILS[linkCode], taken_over: takenOver() }
      : linkCode === 'version_mismatch'
        ? { state: 'failed', code: linkCode, detail: LINK_DETAILS[linkCode], ...(q.get('linkupdate') === 'none' ? {} : { update: q.get('linkupdate') === 'window' ? ('window' as const) : ('core' as const) }) }
      : linkCode
      ? { state: 'failed', code: linkCode, detail: LINK_DETAILS[linkCode] ?? 'the handshake failed' }
      : name === 'core_setup'
        ? { state: 'none' }
        : undefined
/** The active SSH core's link as the application's state says it, with X11 (`x11=`). */
const x11Link = (name: AppState['screen']): AppState['core'] | undefined => {
  const row = coresList.cores.find((c) => c.active)
  return x11Param && row?.link?.state === 'linked' && !coreLink(name) ? row.link : undefined
}
/** The active core's link in the application's state with what its welcome said (`corever=`, `corecaps=`). */
const welcomeLink = (name: AppState['screen']): AppState['core'] | undefined => {
  if (!Object.keys(coreWelcome).length || coreLink(name)) return undefined
  const link = x11Link(name) ?? F.appState(name).core
  return link?.state === 'linked' ? { ...link, ...coreWelcome } : undefined
}
const state = (name: AppState['screen'], extra: Partial<AppState> = {}): AppState =>
  F.appState(name, {
    ...(coreLink(name) ? { core: coreLink(name)! } : {}),
    ...(x11Link(name) ? { core: x11Link(name)! } : {}),
    ...(welcomeLink(name) ? { core: welcomeLink(name)! } : {}),
    active_core: coresList.active,
    work_mode: workMode,
    ...(accountName && name === 'workspace' ? { account: { id: F.ACCOUNT, user_id: F.ACCOUNT, name: accountName, roles: ['admin', 'operator'] } } : {}),
    ...(q.get('roles') && name === 'workspace' ? { account: { id: F.ACCOUNT, user_id: F.ACCOUNT, roles: q.get('roles')!.split(',') } } : {}),
    ...(standalone ? { account: null } : {}),
    ...extra,
  })
/** The Systems view and the question about a new host: their commands and parameters are in kb-mock.ts. */
const targetsMock = targetsPreview(q)
let evidenceAsked = 0
const kbMock = kbPreview(q, standalone, targetsMock)
/** Workspaces and issues; their parameters are in workspaces-mock.ts and issues-mock.ts. */
const workspacesMock = workspacesPreview(q, standalone)
const issuesMock = issuesPreview(q)
const updatesMock = updatesPreview(q, () => shownCore())
agents = workspacesMock.markAgents(agents)
/** hostq=name_differs|ambiguous|key_changed|two|both_key|both_certificate|first_key  whether the machine of ssh-1 is a known host; hostqerr=<code> refuses the answer */
const ofKind = F.hostQuestionsByKind[q.get('hostq') ?? '']
let hostQuestions = q.get('hostq') === 'two' ? F.hostQuestionsTwo : ofKind ? [ofKind] : F.hostQuestions.filter((x) => x.kind === q.get('hostq'))
if (q.get('clones')) sessions = [...F.clones, ...sessions]
sessions = workspacesMock.markSessions(sessions)
if (q.get('outside') === '1') webPrompts = webPrompts.map((x) => ({ ...x, outside: outsideView }))
/** The direct connections: the ways into a host and the person's own sessions; their parameters are in access-mock.ts. */
const accessMock = accessPreview(q, {
  get: () => sessions,
  set: (rows) => {
    sessions = rows
    void emit('sessions', sessions)
  },
})
/** The consoles of devices; their parameters are in console-mock.ts. */
const consoleMock = consolePreview(q, { get: () => sessions, set: (rows) => ((sessions = rows), void emit('sessions', sessions)) }, within, (cmd, args) => void calls.push({ cmd, args }))
/** Who caused a question of ssh (`asker=`): the conversation of the Claude Code tab, the session viewed in tab 4, or an
 * agent conversation with no open tab. */
function placed(v: PromptsView, asker: string | null = q.get('asker')): PromptsView {
  const by = () =>
    asker === 'agent' ? { conversation: 'conv-demo-0001' } : asker === 'view' ? { session: 'ssh-2' } : asker === 'person' ? { session: 'user-web01' } : asker === 'conversation' ? { conversation: 'conv-demo-0042f9c1-7d1e' } : {}
  return { questions: v.questions.map((x) => ({ ...x, ...by() })), notices: v.notices.map((n) => ({ ...n, ...by() })) }
}
let prompts = placed(F.prompts(dialog === 'again' ? 'password' : dialog && dialog in F.questions ? dialog : null))

/** What the page asked for, for the keyboard checks of the screenshot script (never a typed value). */
const calls: { cmd: string; args: Record<string, unknown> }[] = []

// ---- the installation of a core (`setup=install-…`, CoreInstall.vue): the probe and plan in force, and the run
let installProbeView: InstallProbe | null = null
let installPlanView: InstallPlan | null = null
let installPlans = 0
let installFinish: ((o: InstallOutcome) => void) | null = null
/** The probes whose wizard was closed (`core_install_close`), and whether the first RDP sign-in ended at once. */
const installClosed = new Set<string>()
/** The checks that have not answered, by the page's attempt: `core_install_probe_cancel` ends them. */
const installWaiting = new Map<string, (e: unknown) => void>()
/** A check that does not answer. `setup=…-late`: the window could not stop it any more, and its answer still comes. */
function installWaits<T>(attempt: unknown, late: () => T): Promise<T> {
  return new Promise((resolve, reject) => {
    installWaiting.set(String(attempt), (e) => (q.get('setup')?.endsWith('-late') ? setTimeout(() => resolve(late()), 200) : reject(e)))
  })
}
let installLogonEnded = false
let installSudoAnswered: ((choice: string) => void) | null = null
/** The UAC prompt of a run (`install-rdp-uac-accept`): answered by the person's first click in the shown session. */
let installUacAnswered: (() => void) | null = null

/** A run through the UAC prompt (`install-rdp-uac-…`): the session opens, the prompt waits in it, then the scenario's end. */
function runUacInstall(plan: string, uac: string, at: number, step: (id: number, state: string, rc?: number | null) => Promise<void>, finish: (o: InstallOutcome) => void, installed: InstallOutcome): void {
  const session = (state: 'open' | 'closed') => emit('core-install-session', state === 'open' ? { plan, state, width: 1280, height: 800 } : { plan, state })
  const tell = (state: string) =>
    emit('core-install-uac', { plan, step: at, state, host: installProbeView?.host ?? '', account: 'tester', prompt: F.uacPrompt(q.get('setup')), limit_s: 300 })
  const end = async (state: string, code: string, detail: string) => {
    await tell(state)
    await emit('core-install-output', { plan, step: at, line: `partnerit-install: failed ${code.replace('windows_', '').replace('timeout', 'expired')}` })
    await step(at, 'failed', 1)
    await session('closed')
    finish({ state: 'failed', code, step: at, detail, version: null })
  }
  void (async () => {
    await session('open')
    await step(at, 'running')
    await tell('waiting')
    if (uac === 'declined') return end('declined', 'windows_uac_declined', 'the UAC prompt was answered No or closed: nothing was installed')
    if (uac === 'timeout') return end('timed_out', 'windows_uac_timeout', 'the elevated installation did not start in time (no answer to a UAC prompt, or Windows did not raise the rights); nothing was installed, and a Yes after this time installs nothing')
    if (uac === 'unavailable') return end('failed', 'windows_uac_unavailable', 'Windows did not start the elevated installation: The operation was canceled by the user policy.')
    if (uac === 'accepted') return tell('accepted')
    installUacAnswered = async () => {
      installUacAnswered = null
      await tell('accepted')
      await new Promise((r) => setTimeout(r, 300))
      await step(at, 'done', 0)
      await step(at + 1, 'running')
      await step(at + 1, 'done', 0)
      await session('closed')
      finish(installed.state === 'installed' ? { ...installed, path: 'C:\\Program Files\\PartnerIT\\partnerit-core.exe' } : installed)
    }
  })()
}

/** A run of the plan as the window reports it: the steps' events and output, then its outcome, by scenario. */
function runInstall(plan: string): Promise<InstallOutcome> {
  const s = q.get('setup') ?? ''
  const steps = installPlanView?.steps ?? []
  const step = (id: number, state: string, rc: number | null = null) => emit('core-install-step', { plan, step: id, state, rc })
  const out = (id: number, line: string) => emit('core-install-output', { plan, step: id, line })
  const tick = () => new Promise((r) => setTimeout(r, 20))
  const doStep = async (id: number, kind: string) => {
    await step(id, 'running')
    for (const l of F.INSTALL_OUTPUT[kind] ?? []) await out(id, l)
    await tick()
    await step(id, 'done', 0)
  }
  return new Promise((resolve) => {
    installFinish = (o) => {
      installFinish = null
      void emit('core-install-finished', { plan, outcome: o })
      resolve(o)
    }
    const path =
      installPlanView?.transport === 'rdp'
        ? installPlanView.install === 'user'
          ? 'C:\\Users\\tester\\AppData\\Local\\Programs\\PartnerIT\\partnerit-core.exe'
          : 'C:\\Program Files\\PartnerIT\\partnerit-core.exe'
        : installPlanView?.install === 'user'
          ? '/home/deploy/.local/bin/partnerit-core'
          : '/usr/bin/partnerit-core'
    const installed: InstallOutcome = { state: 'installed', version: F.INSTALL_VERSION, core_reports: F.INSTALL_VERSION, path }
    void (async () => {
      const uac = F.uacScenario(s)
      const stopAt = s === 'install-untrusted' || s === 'install-rdp-run-start-failed' ? 0 : s === 'install-running' || s.startsWith('install-failed') ? 3 : ['install-sudo', 'install-su', 'install-cancelled', 'install-rdp-consent'].includes(s) || uac ? 2 : steps.length + 1
      for (const st of steps) if (st.id < stopAt) await doStep(st.id, st.kind)
      const at = steps.find((x) => x.id === stopAt)
      if (uac && at) return runUacInstall(plan, uac, at.id, step, (o) => installFinish?.(o), installed)
      if (s === 'install-running' || s === 'install-cancelled') {
        if (at) {
          await step(at.id, 'running')
          for (const l of F.INSTALL_OUTPUT[at.kind] ?? []) await out(at.id, l)
        }
        return
      }
      if ((s === 'install-sudo' || s === 'install-su') && at) {
        await step(at.id, 'running')
        installSudoAnswered = async (choice) => {
          installSudoAnswered = null
          if (choice === 'cancel') return installFinish?.({ state: 'cancelled', step: at.id })
          await tick()
          await step(at.id, 'done', 0)
          for (const st of steps) if (st.id > at.id) await doStep(st.id, st.kind)
          installFinish?.(installed)
        }
        void emit('core-install-sudo-prompt', { plan, id: 77, host: installProbeView?.host ?? '', kind: s === 'install-su' ? 'su' : 'sudo', account: s === 'install-su' ? 'root' : 'deploy', answerWithinMs: within(112_000) })
        return
      }
      if (s.startsWith('install-failed') && at) {
        await step(at.id, 'running')
        for (const l of ['Reading package lists...', 'Building dependency tree...', `E: Version '${F.INSTALL_VERSION}' for 'partnerit-core' was not found`]) await out(at.id, l)
        await step(at.id, 'failed', 100)
        return installFinish?.({ state: 'failed', code: 'step_failed', step: at.id, detail: `E: Version '${F.INSTALL_VERSION}' for 'partnerit-core' was not found`, version: null })
      }
      if (s === 'install-rdp-run-start-failed') return installFinish?.({ state: 'failed', code: q.get('startcode') ?? 'rdp_shell_not_answering', step: null, detail: 'the Run box did not appear after Win+R, so nothing was typed; Start does open in this session', version: null })
      if (s === 'install-rdp-consent' && at) {
        await step(at.id, 'running')
        await out(at.id, 'partnerit-install: failed not_elevated')
        await step(at.id, 'failed', 1)
        return installFinish?.({ state: 'failed', code: 'windows_elevation_needs_consent', step: at.id, detail: 'the session of this administrator is not elevated (UAC)', version: null })
      }
      if (s === 'install-untrusted') return installFinish?.({ state: 'failed', code: 'root_program_untrusted', step: null, detail: '/usr/local/bin/sudo or a folder above it can be changed by the account that logged in, so it is not certain that it is the system\'s sudo', version: null })
      if (s === 'install-shadowed') return installFinish?.({ state: 'failed', code: 'core_shadowed', step: null, detail: '/usr/local/bin/partnerit-core', version: F.INSTALL_VERSION })
      installFinish?.(installed)
    })()
  })
}

/** The state of the application's tools (`tools=`): failed for a reason, starting, or ready. */
const toolsParam = q.get('tools')
const toolsRetry = q.get('toolsretry')
const toolsStatus = (): ToolsStatus =>
  toolsParam && toolsParam in F.toolsFailures
    ? { state: 'failed', reason: F.toolsFailures[toolsParam] }
    : { state: toolsParam === 'starting' ? 'starting' : 'ready', ...(auditLog ? { audit: F.auditFailures[auditLog] } : {}) }
let auditLog = q.get('auditlog')
let terminals = 0

const counts = () => ({ open: incidents.filter((i) => i.state.state === 'open').length, total: incidents.length, revision: incidents.length })

/** What an agent does, as the core tells it: `minutes` ago it began. */
function activity(terminal: string, state: AgentActivity['state'], minutes = 0): Promise<void> {
  agents = agents.map((a) => (a.terminal === terminal ? { ...a, activity: { state, since: Date.now() - minutes * 60_000 } } : a))
  return emit('agents', agents)
}
// auditmerged=1: records about a host whose record was merged into web01 since, and the record of the merge; =later: the merge
// comes with window.__auditMerge().
let mergedRecords = q.get('auditmerged') ? F.mergedRecords(q.get('auditmerged') === '1') : []
;(window as unknown as { __auditMerge: unknown }).__auditMerge = () => (mergedRecords = F.mergedRecords(true))
function auditPage(filter: AuditFilter, before: number | null, limit: number, after: number | null) {
  const rows = (empty ? [] : [...mergedRecords, ...F.auditRecords]).filter(
    (r) =>
      (before === null || r.seq < before) &&
      (after === null || r.seq > after) &&
      (!filter.kinds.length || filter.kinds.includes(r.kind)) &&
      (!filter.conversation || r.conversation === filter.conversation) &&
      (!filter.from || r.ts >= filter.from) &&
      (!filter.to || r.ts <= filter.to) &&
      (!(filter.sessions.length || filter.session_keys.length) || filter.sessions.includes(String(r.data.session)) || filter.sessions.includes(r.session ?? '') || filter.session_keys.includes(r.session ?? '')) &&
      (!filter.servers.length || filter.servers.includes(String((r.data.context as { server?: string } | undefined)?.server)) || (r.host !== null && filter.servers.includes(r.host))) &&
      // The window filters by the outcome it derives itself (`outcome_of`); the preview uses the page's twin of it.
      (!filter.outcomes.length || filter.outcomes.includes(outcomeOf(r) ?? '')) &&
      (!filter.text || JSON.stringify(r).includes(filter.text)),
  )
  const page = rows.slice(0, limit)
  return { records: page, next_before: rows.length > limit ? page[page.length - 1].seq : null, head_seq: empty ? 0 : 160 + mergedRecords.length, partial: false }
}

function writeLater(id: string): void {
  setTimeout(() => {
    const tab = workspace.tabs.find((t) => t.session.id === id)
    const host = tab?.view ? sessions.find((s) => s.name === tab.view)?.host : undefined
    // An agent CLI asks for bracketed paste once its prompt is up (ask-agent.ts waits for that).
    // agenttitle=1 (or long): Claude Code names its terminal after its work, behind a spinner mark (OSC 2, agent-name.ts).
    const own = q.get('agenttitle')
    if (tab?.agent === 'claude' && own) tab.session.term.write(`\x1b]2;\u2810 ${own === 'long' ? 'Rework the login form validation and its error messages for the customer portal' : 'Fix the login form validation'}\x07`)
    const said = consoleMock.terminalText(id) ?? accessMock.terminalText(id)
    tab?.session.term.write(said !== undefined ? said : tab?.view === F.applianceRow.name ? F.APPLIANCE_MENU : tab?.view ? F.viewOutput(host ?? tab.view) : `${tab?.agent ? '\x1b[?2004h' : ''}${F.SHELL_OUTPUT}`)
  }, 50)
}

const powershellMock = powershellPreview(q, () => sessions, (rows) => {
  sessions = rows
  void emit('sessions', sessions)
})
sessions = powershellMock.rows(sessions)

const tabWindowsMock = tabWindowsPreview(q)
mockIPC(
  async (cmd, raw) => {
    const args = (raw ?? {}) as Record<string, unknown>
    // Never a typed value, and nothing of the user's input or of a channel: only that the call was made.
    if (cmd !== 'prompt_answer' && cmd !== 'rdp_prompt_answer' && cmd !== 'rdp_entra_paste' && cmd !== 'vnc_prompt_answer' && cmd !== 'console_prompt_answer' && cmd !== 'web_prompt_answer' && cmd !== 'ssh_link_prompt_answer' && cmd !== 'core_install_sudo_answer' && cmd !== 'rdp_powershell_password')
      // A pairing code is a credential: the call is noted without its arguments.
      calls.push({ cmd, args: cmd.startsWith('terminal_') || cmd.startsWith('rdp_view_') || cmd.startsWith('vnc_view_') || cmd.startsWith('web_view_') || cmd.startsWith('display_view_') || cmd.startsWith('core_install_view_') || cmd === 'core_register_wss' ? {} : args })
    if (cmd === 'display_places' && q.get('slowstart') === '1') await new Promise((r) => window.addEventListener('preview-start-on', r, { once: true }))
    const tabWindowsAnswer = tabWindowsMock.handle(cmd, args)
    if (tabWindowsAnswer) return tabWindowsAnswer.value
    const messageAnswer = heldMessagesMock.handle(cmd, args)
    if (messageAnswer) return messageAnswer.value
    // The registry of systems and the knowledge base (kb-mock.ts).
    const kbAnswer = kbMock.handle(cmd, args)
    if (kbAnswer) return workspacesMock.mark(cmd, kbAnswer.value)
    const workspacesAnswer = workspacesMock.handle(cmd, args)
    if (workspacesAnswer) return workspacesAnswer.value
    const issuesAnswer = issuesMock.handle(cmd, args)
    if (issuesAnswer) return issuesAnswer.value
    const updatesAnswer = updatesMock.handle(cmd, args)
    if (updatesAnswer) return updatesAnswer.value
    const targetsAnswer = targetsMock.handle(cmd, args)
    if (targetsAnswer) return targetsAnswer.value
    const powershellAnswer = powershellMock.handle(cmd, args)
    if (powershellAnswer) return powershellAnswer.value
    const consoleAnswer = consoleMock.handle(cmd, args)
    if (consoleAnswer) return consoleAnswer.value
    const accessAnswer = accessMock.handle(cmd, args)
    if (accessAnswer) return accessAnswer.value
    switch (cmd) {
      case 'agent_programs':
        return args.terminal === 'term-agent-1' && programsParam === 'running' ? { display: F.DISPLAY_AGENT, programs: RUNNING } : { display: null, programs: [] }
      case 'display_programs_decide':
        displays = args.decision === 'end' ? displays.filter((v) => v.name !== args.name) : displays.map((v) => (v.name === args.name ? { ...v, owner: 'person' as const, conversation: null, left: left(true) } : v))
        setTimeout(() => void emit('display_sessions', displays), 30)
        return { decision: args.decision, programs: RUNNING.length }
      case 'host_questions':
        return hostQuestions
      case 'host_question_answer':
        if (q.get('hostqerr')) throw { code: q.get('hostqerr') }
        hostQuestions = hostQuestions.filter((x) => x.session !== args.session)
        return { state: 'answered', host_id: args.hostId, short_id: String(args.hostId).slice(0, 8), created: args.answer === 'another_machine' }
      case 'host_address_split':
        return { host_id: args.hostId, short_id: String(args.hostId).slice(0, 8), address: args.address }
      case 'get_locale':
        return q.get('lang') ?? 'en'
      case 'desktop_theme_get':
        return themePalette()
      case 'desktop_theme_settings':
        return { ...themeSettings }
      case 'desktop_theme_set_enabled':
        themeSettings.enabled = Boolean(args.enabled)
        void emit('desktop_theme_changed', themePalette())
        return null
      case 'app_state':
        if (screen === 'mode-choice') return state('mode_choice')
        if (screen === 'login') return state('login', { notice: q.get('notice') })
        if (screen === 'login-waiting') return state('login', { login_waiting: true, login_code: 'HD6M-EW82' })
        if (screen === 'login-error') return state('login', { login_error: q.get('loginerror') ?? 'refused' })
        if (screen === 'starting') return state('starting')
        if (screen === 'core-setup') return state('core_setup')
        if (screen === 'core-failed') return state('starting')
        return state('workspace', { status: q.get('status') })
      case 'core_question_answer':
        return null
      case 'core_questions_open':
        return []
      case 'core_link_retry':
        // As the window does it: the command only starts the link, and the core's login is not known until the link is up.
        coresList = { ...coresList, cores: coresList.cores.map((c) => (c.id === args.id ? { ...c, link: { state: 'connecting' }, login: undefined } : c)) }
        emitCores()
        setTimeout(() => {
          const link = q.get('logoutagain') === 'fail' ? { state: 'failed' as const, code: 'handshake_timeout', detail: 'timed out' } : F.coreWss.link
          coresList = { ...coresList, cores: coresList.cores.map((c) => (c.id === args.id ? { ...c, link } : c)) }
          emitCores()
        }, 400)
        return coresList
      case 'core_refused_steps_clear':
        return { cleared: 3 }
      case 'cores_list':
      case 'cores_detect':
        return coresList
      case 'core_register_rdp': {
        // The window links the new core and its RDP link asks (`setup=rdp-link`): it does not answer in the preview.
        if (q.get('setup') === 'rdp-link') return new Promise(() => {})
        const core = args.core as Record<string, unknown>
        const port = Number(core.port ?? 3389)
        const row = {
          ...F.coreRdp,
          id: `rdp:${core.account}@${core.host}:${port}`,
          name: (core.name as string) ?? `${core.account}@${core.host}`,
          host: String(core.host),
          port,
          account: String(core.account),
          connect_at_start: Boolean(core.connectAtStart),
        }
        const activate = Boolean(core.activate) || coresList.active === null
        coresList = { ...coresList, cores: [...coresList.cores.filter((c) => c.id !== row.id).map((c) => ({ ...c, active: activate ? false : c.active })), { ...row, active: activate }] }
        coresList.active = coresList.cores.find((c) => c.active)?.id ?? null
        coresList.setup_needed = false
        emitCores()
        return coresList
      }
      case 'window_key':
        // A window without the command refuses it (`ownkey=1`: this one has it).
        if (q.get('ownkey') !== '1') throw { code: 'unknown_command', data: null }
        return 'ed25519:FAKEwindowkeyFAKEwindowkeyFAKEwindowkeyFAK'
      case 'core_register_wss':
      case 'core_register_ssh': {
        // Pairing waits for the core (`setup=pairing`: it does not answer in the preview); a refusal names its code.
        if (q.get('setup') === 'pairing' || q.get('setup') === 'ssh-link' || q.get('setup') === 'ssh-link-compatible') return new Promise(() => {})
        if (q.get('setup') === 'wss-wrong') throw { code: 'wrong_pairing_code', data: { detail: 'the pairing code does not match' } }
        const core = args.core as Record<string, unknown>
        const row =
          cmd === 'core_register_wss'
            ? { ...F.coreWss, id: `wss:${core.account}@${core.host}:${core.port}`, name: (core.name as string) ?? `${core.account}@${core.host}`, host: String(core.host), port: Number(core.port), account: String(core.account) }
            : { ...F.coreSsh, id: `ssh:${core.destination}`, name: (core.name as string) ?? String(core.destination), destination: String(core.destination) }
        const activate = Boolean(core.activate) || coresList.active === null
        coresList = { ...coresList, cores: [...coresList.cores.filter((c) => c.id !== row.id).map((c) => ({ ...c, active: activate ? false : c.active })), { ...row, active: activate }] }
        coresList.active = coresList.cores.find((c) => c.active)?.id ?? null
        coresList.setup_needed = false
        emitCores()
        return coresList
      }
 // The installation of a core (`setup=install-…`): without such a scenario the right core is already there.
      case 'core_install_probe': {
        const scenario = q.get('setup')
        if (scenario?.startsWith('install-probing') || (scenario === 'install-login-asking' && args.interactive))
          return installWaits(args.attempt, () => ({ ...F.installProbe(scenario, String(args.host), null, false), id: 'p-late' }))
        installProbeView = F.installProbe(scenario, String(args.host), (args.user as string | undefined) ?? null, Boolean(args.interactive))
        return installProbeView
      }
      case 'core_install_probe_rdp':
        if (q.get('setup') === 'install-rdp-password' || q.get('setup')?.startsWith('install-rdp-waiting')) return installWaits(args.attempt, () => F.installRdpProbe(String(args.probe), String(args.account), null))
        // `install-rdp-logon-ended`: Windows ends the first sign-in's session at once; the next one works.
        if (q.get('setup') === 'install-rdp-logon-ended' && !installLogonEnded) {
          installLogonEnded = true
          throw { code: 'rdp_logon_ended', data: { detail: 'the session ended right after the logon' } }
        }
        // `install-rdp-start-failed`: PowerShell does not start in the session, for the reason of `startcode`.
        if (q.get('setup') === 'install-rdp-start-failed') throw { code: q.get('startcode') ?? 'rdp_shell_not_answering', data: { detail: 'the worker did not start' } }
        return F.installRdpProbe(String(args.probe), String(args.account), q.get('setup'))
      case 'core_install_probe_cancel': {
        const end = installWaiting.get(String(args.attempt))
        installWaiting.delete(String(args.attempt))
        end?.({ code: 'install_probe_cancelled', data: {} })
        return Boolean(end) && !q.get('setup')?.endsWith('-late')
      }
      case 'core_install_plan':
        // `install-unsigned`, `install-bad-signature`: the release's checksum file has no signature, or not the project's.
        if (q.get('setup') === 'install-unsigned') throw { code: 'install_signature_missing', data: { file: 'SHA256SUMS-linux.asc' } }
        if (q.get('setup') === 'install-bad-signature') throw { code: 'install_signature_invalid', data: { file: 'SHA256SUMS-linux.asc', detail: 'the signature does not verify with the key BE95 BD2F E561 FCF3 B985 80D3 5E04 87A3 C99A 2DA3' } }
        installPlanView = F.installPlan(q.get('setup') ?? '', installProbeView!, args as { transport?: string; route?: string; install?: string; admin?: string }, ++installPlans)
        return installPlanView
      case 'core_install_file': {
        const verified = Boolean(args.sumsPath)
        if (verified && q.get('setup') === 'install-file-unsigned') throw { code: 'install_sums_signature_missing', data: { file: 'SHA256SUMS-linux.asc' } }
        installPlanView = { ...installPlanView!, chosen: { sha256: F.FAKE_SHA, verified } }
        return { file: { name: installPlanView.file!.name, size: 10_394_112, sha256: F.FAKE_SHA, verified }, plan: installPlanView }
      }
      case 'core_install_run':
        return runInstall(String(args.plan))
      case 'core_install_cancel':
        installFinish?.({ state: 'cancelled', step: 2 })
        return null
      case 'core_install_close':
        // How many kept RDP connections were closed: the probe's one the first time, none after (it is idempotent).
        return installClosed.has(String(args.probe)) ? 0 : (installClosed.add(String(args.probe)), 1)
      case 'core_install_view_open': {
        if (!installPlanView || args.plan !== installPlanView.id) throw { code: 'install_session_not_shown', data: {} }
        const channel = args.onFrame as { onmessage: (m: unknown) => void }
        const prompt = F.uacPrompt(q.get('setup'))
        const look = prompt === 'silent' ? 'windows' : `uac-${prompt}` as const
        const view = D.openView(installPlanView.id, { width: 1280, height: 800 }, installProbeView?.host ?? '', (m) => channel.onmessage(m), look)
        return { view, width: 1280, height: 800, control: 'user' }
      }
      case 'core_install_view_ack':
        D.ack(Number(args.view), Number(args.count))
        return null
      case 'core_install_view_close':
        D.closeView(Number(args.view))
        return null
      case 'core_install_view_input': {
        const events = args.events as RdpInput[]
        const n = D.input(events)
        // `install-rdp-uac-accept`: the person's click in the session answers the prompt (the window never does).
        if (q.get('setup') === 'install-rdp-uac-accept' && events.some((e) => e.type === 'button' && e.down)) installUacAnswered?.()
        return n
      }
      case 'core_install_sudo_answer':
        // Only which question and which choice: never the value.
        calls.push({ cmd, args: { id: args.id, choice: args.choice } })
        void emit('core-install-sudo-prompt-withdrawn', { plan: installPlanView?.id, id: args.id })
        installSudoAnswered?.(String(args.choice))
        return null
      case 'core_activate':
        coresList = { ...coresList, active: String(args.id), cores: coresList.cores.map((c) => ({ ...c, active: c.id === args.id })) }
        emitCores()
        void emit('app-state', state('workspace', { status: q.get('status') }))
        return coresList
      case 'core_unregister': {
        if (q.get('unpair') === 'stopped' && !args.force) throw { code: 'core_not_unpaired', data: { reason: 'core_not_running', detail: null } }
        if (q.get('forced') === 'slow' && args.force) return new Promise(() => {})
        if (q.get('unpair') === 'fail' && !args.force) throw { code: 'core_not_unpaired', data: { reason: 'link_lost', detail: { detail: 'the link ended during the handshake: connection refused' } } }
        const cores = coresList.cores.filter((c) => c.id !== args.id)
        if (coresList.active === args.id && cores[0]) cores[0] = { ...cores[0], active: true }
        coresList = { cores, active: cores.find((c) => c.active)?.id ?? null, setup_needed: cores.length === 0 }
        emitCores()
        return { revoked: !args.force }
      }
      case 'core_set_connect_at_start': {
        const row = coresList.cores.find((c) => c.id === args.id)
        if (!row) throw { code: 'core_not_found', data: {} }
        coresList = { ...coresList, cores: coresList.cores.map((c) => (c.id === row.id ? { ...c, connect_at_start: Boolean(args.connectAtStart) } : c)) }
        emitCores()
        return coresList
      }
      case 'core_set_web_local': {
        const row = coresList.cores.find((c) => c.id === args.id)
        if (!row) throw { code: 'core_not_found', data: {} }
        coresList = { ...coresList, cores: coresList.cores.map((c) => (c.id === row.id ? { ...c, web_local: Boolean(args.webLocal) } : c)) }
        emitCores()
        return coresList
      }
      case 'core_end_all_and_stop': {
        // The core answers, stops and tells the window: its link then reads `core_link_stopped`.
        if (q.get('stop') === 'refused') throw { code: 'not_current_window', data: { detail: 'only the window the core is linked to now may stop it' } }
        const id = (args.coreId as string | undefined) ?? coresList.active
        coresList = {
          ...coresList,
          cores: coresList.cores.map((c) => (c.id === id ? { ...c, link: { state: 'failed', code: 'core_link_stopped', detail: 'the core stopped' } } : c)),
        }
        emitCores()
        return { ended: { agents: 1, ssh: 2, rdp: 0, vnc: 0, web: 0, display: 1, holds: 0 }, stopping: true }
      }
      case 'core_set_forwarding': {
        // The change is kept on the row; the window holds a link to the core when its row says so.
        const row = coresList.cores.find((c) => c.id === args.id)
        if (!row) throw { code: 'core_not_found', data: {} }
        if (row.transport !== 'ssh') throw { code: 'core_not_ssh', data: {} }
        const x11 = args.forwardX11 === undefined ? Boolean(row.forward_x11) : Boolean(args.forwardX11)
        const changed = {
          ...row,
          forward_agent: args.forwardAgent === undefined ? row.forward_agent : Boolean(args.forwardAgent),
          forward_x11: x11,
          x11_trusted: x11 ? (args.x11Trusted === undefined ? Boolean(row.x11_trusted) : Boolean(args.x11Trusted)) : false,
        }
        coresList = { ...coresList, cores: coresList.cores.map((c) => (c.id === row.id ? changed : c)) }
        emitCores()
        return { applies: 'next_link', linked: (row.active && coreLink('workspace') === undefined) || row.link?.state === 'linked', view: coresList }
      }
      // The system's dialogs (tauri-plugin-dialog, dialogs.ts): the preview answers as if the person chose at once.
      case 'plugin:dialog|open':
        if (q.get('pick') === 'cancel') return null
        if (!(args.options as { multiple?: boolean } | undefined)?.multiple) return F.chosenPaths[0]
        return q.get('files') === 'failed' ? [F.chosenPaths[0], F.chosenPaths[2]] : F.chosenPaths.slice(0, 2)
      case 'plugin:dialog|save': {
        if (q.get('pick') === 'cancel') return null
        const suggested = String((args.options as { defaultPath?: string } | undefined)?.defaultPath ?? 'download')
        return suggested.startsWith('/') ? suggested : `/home/demo/Downloads/${suggested}`
      }
      case 'display_tab_closed':
        return null
      case 'connect_core_get':
        // connectcore=slow: the setting is read only when the event `preview-connect-core` comes.
        if (q.get('connectcore') === 'slow') await new Promise((r) => window.addEventListener('preview-connect-core', r, { once: true }))
        return connectCores.get(String(args.hostId)) ?? null
      case 'connect_core_set':
        connectCores.set(String(args.hostId), String(args.coreId))
        return null
      case 'work_mode_set':
        // The application would end all work and restart; the preview answers, so the page keeps its "restarting" state.
        if (pinned) throw { code: 'work_mode_from_environment' }
        if (q.get('modefail') === '1') throw { code: 'settings_not_saved', data: { detail: 'Permission denied (os error 13)' } }
        return null
      case 'clipboard_read_text': {
        const held = (window as unknown as { __preview: { clipboard?: string | null } }).__preview.clipboard
        if (typeof held !== 'string') throw { code: 'clipboard_unavailable' }
        return held
      }
      case 'core_ready':
      case 'terminal_ack':
      case 'terminal_input':
        // A session's view answers as its shell would: with an echo of the typed text.
        workspace.tabs.find((t) => t.view && t.session.id === args.id)?.session.term.write(String(args.data ?? ''))
        // An agent's CLI shows a pasted text in its input line (askecho=0: it does not).
        if (q.get('askecho') !== '0' && String(args.data ?? '').length > 20) workspace.tabs.find((t) => t.agent && t.session.id === args.id)?.session.term.write(String(args.data).replace(/\x1b\[20[01]~/g, ''))
        // askq=1: the agent's CLI asks something right after a task was pasted into it.
        if (q.get('askq') === '1' && String(args.data ?? '').length > 20) workspace.tabs.find((t) => t.agent && t.session.id === args.id)?.session.term.write('\r\nDo you want to run this command?\r\n❯ 1. Yes\r\n  2. No\r\n')
        return null
      case 'terminal_resize':
      case 'terminal_close':
        // An agent without a tab ended from the Sessions panel (job-48yx): it leaves the list; endcall=gone, it had ended.
        if (cmd === 'terminal_close' && args.tab === false) {
          calls.push({ cmd, args: { id: args.id, tab: false } })
          if (q.get('endcall') === 'gone') throw { code: 'terminal_not_found' }
          agents = agents.filter((a) => a.terminal !== args.id)
          setTimeout(() => void emit('agents', agents), 30)
        }
        // Only the answer about the agent's programs, as with the questions above.
        if (args.programs) calls.push({ cmd, args: { programs: args.programs } })
        if (args.programs === 'end') await new Promise((r) => setTimeout(r, 400))
        if (args.programs && q.get('progerr')) throw { code: 'core_link_lost' }
        return null
      case 'login_start':
        if (q.get('problem')) throw { code: q.get('problem'), data: { detail: 'the window could not be created: no display' } }
        return null
      case 'agent_clis':
        if (q.get('clis') === 'fail') throw { code: 'core_not_linked' }
        return F.agentClis(q.get('clis'))
      // Where an empty directory leads (job-1tvn): `defaultdir=missing` not created yet, `=windows` a Windows core,
      // `=fail` a core that cannot say.
      case 'agent_default_directory': {
        const d = q.get('defaultdir')
        if (d === 'fail') throw { code: 'agent_directory_invalid', data: { detail: 'the account has no home directory' } }
        if (d === 'windows') return { path: 'C:\\Users\\User\\PartnerIT', exists: false }
        return { path: '/home/admin/PartnerIT', exists: d !== 'missing' }
      }
      // The remembered agent: `lastagent=codex:~/projects/demo-site`; `agentdir=missing` (or another state of the check).
      case 'agent_choice_get': {
        const [cli, ...directory] = (q.get('lastagent') ?? '').split(':')
        return agentChoices.get(String(args.onCore)) ?? (cli ? { cli, directory: directory.join(':') } : null)
      }
      case 'agent_choice_set':
        agentChoices.set(String(args.onCore), { cli: String(args.cli), directory: String(args.directory) })
        return null
      case 'approval_notifications_get':
        return approvalNotifications
      case 'approval_notifications_set':
        if (q.get('noticesfail') === '1') throw { code: 'settings_not_saved', data: { detail: 'Permission denied (os error 13)' } }
        approvalNotifications = String(args.value)
        return null
      case 'agent_directory_check': {
        const typed = String(args.directory)
        return { path: typed ? typed.replace(/^~/, '/home/admin') : '/home/admin/PartnerIT', state: q.get('agentdir') ?? 'ok' }
      }
      case 'logout':
        // Every core with a link gets the logout.
        coresList = { ...coresList, cores: coresList.cores.map((c) => (c.link?.state === 'linked' && (c.login || c.logout_left) ? { ...c, login: { state: 'signed_out' }, logout_left: undefined } : c)) }
        emitCores()
        if (screen === 'login') void emit('app-state', state('login', { notice: coresList.cores.some((c) => c.logout_left) ? 'logout_incomplete' : 'logout' }))
        return null
      case 'login_cancel':
      case 'server_url_set':
        return null
      case 'terminal_open':
        return { id: `term-shell-${++terminals}` }
      case 'agent_start': {
        const r = args.request as { cli: string; directory?: string }
        const third = r.cli === thirdCli
        const state = F.agentClis(null).find((c) => c.cli === r.cli)!
        const err = q.get('agenterror') ?? ''
        if (third && err === '1') throw { code: 'agent_start_failed', data: { detail: F.AGENT_START_ERROR } }
        if (third && F.CODEX_REFUSALS[err]) throw { code: 'agent_start_failed', data: { detail: F.CODEX_REFUSALS[err] } }
        if (third && F.GROK_REFUSALS[err]) throw { code: 'agent_start_failed', data: { detail: F.GROK_REFUSALS[err] } }
        if (third && F.ANTIGRAVITY_REFUSALS[err]) throw { code: 'agent_start_failed', data: { detail: F.ANTIGRAVITY_REFUSALS[err] } }
        if (third && err === 'notloggedin')
          throw { code: 'agent_cli_not_logged_in', data: { name: state.name, command: state.command, login_command: state.login_command } }
        if (third && (err === 'missing' || err === 'outside' || err === 'cursor'))
          throw {
            code: 'agent_cli_missing',
            data: { name: state.name, command: state.command, outside_path: err === 'outside' ? `/home/operator/.nvm/versions/node/v22.12.0/bin/${state.command}` : null, detail: err === 'cursor' ? F.CURSOR_AGENT_ONLY : null },
          }
        if (third && err === 'tools') throw { code: 'tools_failed', data: F.toolsFailures.audit_locked }
        return agents.find((a) => a.cli === r.cli && (a.terminal === 'term-agent-long') === Boolean(r.directory?.includes('customer-portal'))) ?? agents.find((a) => a.cli === r.cli) ?? F.agents[0]
      }
      case 'session_view':
        return { terminal: `term-view-${String(args.name)}`, cols: 220, rows: 50 }
      case 'terminal_subscribe':
        writeLater(String(args.id))
        return { subscription: 1 }
      case 'terminal_list':
        return []
      case 'prompts_pending':
        return asksHere(args) ? prompts : { questions: [], notices: [] }
      case 'prompt_answer':
        // Only which question and which choice: never the value.
        calls.push({ cmd, args: { id: args.id, choice: args.choice } })
        if (askAgain > 0 && args.choice === 'text' && prompts.questions[0]) {
          // The server asks again at once, as after a wrong password: the same question under a new id.
          askAgain -= 1
          prompts = { questions: [{ ...prompts.questions[0], id: prompts.questions[0].id + 100, text: `Permission denied, please try again.\n${prompts.questions[0].text}` }], notices: prompts.notices }
        } else {
          prompts = { questions: [], notices: prompts.notices }
        }
        void emit('ssh-prompts', prompts, askCore ?? undefined)
        return null
      case 'prompt_notice_dismiss':
        prompts = { questions: prompts.questions, notices: [] }
        void emit('ssh-prompts', prompts, askCore ?? undefined)
        return null
      case 'ssh_link_prompts_open':
        return linkPrompts
      case 'ssh_link_prompt_answer':
        // Only which question and which choice: never the value. The window removes the question without an event.
        calls.push({ cmd, args: { id: args.id, choice: args.choice } })
        if (!linkPrompts.some((x) => x.id === args.id)) throw { code: 'question_not_found' }
        linkPrompts = linkPrompts.filter((x) => x.id !== args.id)
        return null
      case 'rdp_prompts_pending':
        return { questions: asksHere(args) ? rdpPrompts : [] }
      case 'rdp_entra_sign_in':
        if (q.get('entrabusy') === '1') throw { code: 'entra_view_busy' }
        void emit('rdp-entra', { core: args.coreId, id: args.id, state: 'open' })
        return null
      case 'rdp_entra_browser':
        if (args.paste) entraReturns = 'paste'
        void emit('rdp-entra', { core: args.coreId, id: args.id, state: 'browser', returns: entraReturns })
        if (q.get('entrabrowser') === 'failed') throw { code: 'entra_browser_failed' }
        return null
      case 'rdp_entra_address':
        return 'https://login.example.test/authorize?client_id=fake'
      case 'rdp_entra_paste':
        // Only that it came: never the address. The preview takes one with `code=` in it.
        calls.push({ cmd, args: { id: args.id } })
        if (!String(args.address).includes('code=')) throw { code: 'entra_paste_not_the_address' }
        void emit('rdp-entra', { core: args.coreId, id: args.id, state: 'finishing' })
        return null
      case 'rdp_entra_cancel':
        void emit('rdp-entra', { core: args.coreId, id: args.id, state: 'closed' })
        return null
      case 'rdp_prompt_answer':
        // Only which question and which choice: never the value.
        calls.push({ cmd, args: { id: args.id, choice: args.choice } })
        rdpPrompts = rdpPrompts.filter((x) => x.id !== args.id)
        winAnswer?.(String(args.choice))
        winAnswer = null
        // To the core that asked: a question of the window's RDP link is under the linked core's id.
        void emit('rdp-prompts', { questions: rdpPrompts }, (args.coreId as string | undefined) ?? askCore ?? undefined)
        return null
      case 'vnc_prompts_pending':
        return { questions: asksHere(args) ? vncPrompts : [] }
      case 'vnc_prompt_answer':
        // Only which question and which choice: never the value.
        calls.push({ cmd, args: { id: args.id, choice: args.choice } })
        vncPrompts = vncPrompts.filter((x) => x.id !== args.id)
        void emit('vnc-prompts', { questions: vncPrompts }, askCore ?? undefined)
        return null
      case 'web_prompts_pending':
        return { questions: asksHere(args) ? webPrompts : [] }
      case 'web_prompt_answer':
        // Only which question and which choice: never the value.
        calls.push({ cmd, args: { id: args.id, choice: args.choice } })
        webPrompts = webPrompts.filter((x) => x.id !== args.id)
        void emit('web-prompts', { questions: webPrompts }, askCore ?? undefined)
        return null
      case 'windows_session_state':
        return { state: winState, ...WIN_TARGET }
      case 'windows_session_open': {
        // As windows_session.rs: `opening`, the RDP questions under the core's id, then `open` (or `closed` with the
        // error's code as the reason) and, once the session is unlocked, the display sessions active again.
        const core = String(args.coreId ?? shownCore() ?? 'local')
        const err = winParam.startsWith('error-') ? WIN_ERRORS[winParam.slice(6)] : undefined
        if (err && !WIN_LATE_ERRORS.has(err.code)) throw err
        winPublish(core, { state: 'opening' })
        if (winParam === 'opening' || winParam.startsWith('logon-')) {
          const held = winParam.slice(6)
          if (WIN_HELD_DETAIL[held]) setTimeout(() => winPublish(core, { state: 'opening', held, detail: WIN_HELD_DETAIL[held] }), 200)
          await new Promise<void>((r) => (winCancel = r))
          winPublish(core, { state: 'closed', reason: 'rdp_cancelled', detail: 'the opening was cancelled' })
          throw { code: 'rdp_cancelled', data: { detail: 'the opening was cancelled' } }
        }
        if (winParam === 'password' || winParam === 'certificate') {
          rdpPrompts = [F.windowsSessionQuestions[winParam === 'password' ? 'password' : 'unknown']]
          void emit('rdp-prompts', { questions: rdpPrompts }, core)
          const choice = await new Promise<string>((r) => (winAnswer = r))
          if (choice === 'cancel' || choice === 'reject') {
            winPublish(core, { state: 'closed', reason: 'rdp_cancelled', detail: 'the sign-in was cancelled' })
            throw { code: 'rdp_cancelled', data: { detail: 'the sign-in was cancelled' } }
          }
        }
        await new Promise((r) => setTimeout(r, 300))
        if (err) {
          winPublish(core, { state: 'closed', reason: err.code, detail: String(err.data.detail) })
          throw err
        }
        winPublish(core, { state: 'open' })
        if (winParam !== 'waiting') setTimeout(() => setDisplayState('active', core), 200)
        return { state: 'open', open_ms: 0 }
      }
      case 'windows_session_cancel': {
        const was = winState === 'opening'
        // An RDP question of the opening goes with it.
        if (winAnswer) winAnswer('cancel')
        winAnswer = null
        if (rdpPrompts.length) {
          rdpPrompts = []
          void emit('rdp-prompts', { questions: [] }, String(args.coreId ?? shownCore() ?? 'local'))
        }
        winCancel?.()
        winCancel = null
        return { cancelled: was }
      }
      case 'windows_session_close': {
        const core = String(args.coreId ?? shownCore() ?? 'local')
        const was = winState === 'open'
        if (was) {
          winPublish(core, { state: 'closed', reason: 'closed_by_person', detail: null })
          setDisplayState('disconnected', core)
        }
        return { closed: was }
      }
      case 'display_sessions':
        return ownLists(args) ? displays : askCore === args.coreId ? displays.slice(0, 1) : []
      case 'display_places':
        return []
      case 'display_choice':
        return null
      case 'display_window_fit':
        return null
      case 'display_window_info':
        return { core: shownCore() ?? 'local', name: F.DISPLAY_AGENT, program: 'gedit', place: 'window', window: 'display-1' }
      case 'display_open':
      case 'display_move': {
        const place = (args.place ?? args.to ?? 'tab') as string
        const shown = { core: String(args.coreId ?? shownCore() ?? 'local'), name: String(args.name), program: String(args.program ?? 'Programs of Claude Code'), place, window: place === 'window' ? 'display-1' : null }
        void emit(DISPLAY_PLACE_EVENT, shown)
        return shown
      }
      case 'display_view_open': {
        const v = displays.find((x) => x.name === args.name)
        if (!v) throw { code: 'session_failed', data: { kind: 'no_session', detail: `There is no display session '${String(args.name)}'.` } }
        if (v.state !== 'active') throw { code: v.state === 'disconnected' ? 'display_session_disconnected' : 'display_window_here', data: {} }
        const channel = args.onFrame as { onmessage: (m: unknown) => void }
        const view = D.openView(v.name, { width: v.width, height: v.height }, 'build-01', (m) => channel.onmessage(m), 'x11')
        return { view, width: v.width, height: v.height, control: 'user' }
      }
      case 'display_view_ack':
        D.ack(Number(args.view), Number(args.count))
        return null
      case 'display_view_close':
        D.closeView(Number(args.view))
        return null
      case 'display_view_input':
        return D.input(args.events as RdpInput[])
      case 'web_files_answer':
      case 'web_download_answer':
        webPrompts = webPrompts.filter((x) => x.id !== args.id)
        void emit('web-prompts', { questions: webPrompts }, askCore ?? undefined)
        return null
      case 'web_downloads':
        return desktopParam === 'web-downloads' ? F.webDownloads : []
      case 'files_put': {
        // A file of this computer to the core: refused when it is too large, else sent in steps (`files=sending`: it
        // stays at the first step, so the progress is seen).
        const path = String(args.path)
        const name = path.split('/').pop() ?? path
        const transfer = String(args.transfer)
        const size = 6_815_744
        if (path.includes('large')) {
          void emit('file-transfer', { transfer, direction: 'put', name, size: 0, sent: 0, state: 'failed', code: 'file_too_large' })
          throw { code: 'file_too_large', data: { limit: 104_857_600 } }
        }
        void emit('file-transfer', { transfer, direction: 'put', name, size, sent: Math.round(size * 0.37), state: 'running' })
        if (q.get('files') === 'sending') return new Promise(() => {})
        await new Promise((r) => setTimeout(r, 150))
        return { id: `upload-${transfer}`, name, size }
      }
      case 'files_get': {
        const dest = String(args.dest)
        if (dest.includes('exists') && !args.overwrite) throw { code: 'destination_exists', data: {} }
        await new Promise((r) => setTimeout(r, 150))
        return { name: dest.split('/').pop(), size: 1000 }
      }
      case 'files_cancel':
        return { cancelled: true }
      case 'web_status':
        return browserMissing
          ? { browser: { available: false, error_code: 'no_browser', detail: 'Looked for google-chrome, chromium, chromium-browser and microsoft-edge on PATH.' } }
          : { browser: { available: true, kind: 'chromium', path: '/usr/bin/chromium' } }
      case 'web_clipboard_get':
        if (q.get('webclip') === 'copy-large') throw { code: 'clipboard_too_large', data: { limit: 1024 * 1024 } }
        return { text: 'demo-user-07' }
      case 'clipboard_write_text':
        if (q.get('webclip') === 'copy-unavailable') throw { code: 'clipboard_unavailable', data: {} }
        return null
      case 'web_view_resize':
        D.resizeWeb(String(args.name), Number(args.width), Number(args.height))
        return null
      case 'web_select_options': {
        const size = D.webSize(String(args.name))
        if (!size) return null
        return { reference: 'e31', multiple: false, options: F.webOptions, ...(q.get('selectmore') === '1' ? { more: 4000 } : { more: 0 }), bounds: D.webSelectBounds(size.width) }
      }
      case 'web_select_choose':
        return null
      case 'web_dialog_answer':
        sessions = sessions.map((s) => (s.kind === 'web' && s.name === args.name && s.web ? { ...s, web: { ...s.web, dialog: null } } : s))
        void emit('sessions', sessions)
        return null
      case 'web_tabs': {
        const row = sessions.find((s) => s.kind === 'web' && s.name === args.name)
        if (!row?.web) throw { code: 'session_failed', data: { kind: 'no_session', detail: 'There is no such web session.' } }
        return {
          active: row.web.tabs.find((x) => x.current)?.tab ?? '',
          tabs: row.web.tabs.map((x) => ({ tab: x.tab, url: x.current ? `${x.url}?role=operator&page=1` : x.url, title: x.title })),
        }
      }
      case 'web_user_navigate':
      case 'web_user_back':
      case 'web_user_tab_select':
      case 'web_user_tab_close':
      case 'web_user_tab_new': {
        const row = sessions.find((s) => s.kind === 'web' && s.name === args.name)
        if (!row?.paused) throw { code: 'not_in_control', data: null }
        if (cmd === 'web_user_back') throw { code: 'session_failed', data: { kind: 'no_history', detail: 'There is no earlier page in this tab.' } }
        const web = structuredClone(row.web!)
        // Trying again: the reason goes with the new load and comes back, unless the person accepts this time (webcertagain=opens).
        if (cmd === 'web_user_navigate' && web.certificate_refused) {
          const refused = web.certificate_refused
          const say = (about: typeof refused | null) => {
            sessions = sessions.map((s) => (s.kind === 'web' && s.name === args.name && s.web ? { ...s, web: { ...s.web, certificate_refused: about } } : s))
            void emit('sessions', sessions)
          }
          say(null)
          await new Promise((r) => setTimeout(r, 600))
          if (q.get('webcertagain') !== 'opens') return say(refused), null
          web.certificate_refused = null
        }
        if (cmd === 'web_user_tab_select') web.tabs = web.tabs.map((x) => ({ ...x, current: x.tab === args.tab }))
        if (cmd === 'web_user_tab_close') {
          if (web.tabs.length < 2) throw { code: 'session_failed', data: { kind: 'last_tab', detail: 'The only tab cannot be closed.' } }
          web.tabs = web.tabs.filter((x) => x.tab !== args.tab)
          if (!web.tabs.some((x) => x.current)) web.tabs[0].current = true
        }
        if (cmd === 'web_user_tab_new') web.tabs = [...web.tabs.map((x) => ({ ...x, current: false })), { tab: `tab-demo-${web.tabs.length + 10}`, url: 'about:blank', title: '', current: true }]
        if (cmd === 'web_user_navigate') web.tabs = web.tabs.map((x) => (x.current ? { ...x, url: String(args.url), title: '' } : x))
        const current = web.tabs.find((x) => x.current)!
        sessions = sessions.map((s) => (s.kind === 'web' && s.name === row.name ? { ...s, web: { ...web, url: current.url, title: current.title } } : s))
        void emit('sessions', sessions)
        return null
      }
      case 'approval_picture':
        return await F.elementPicture()
      case 'rdp_session_pause':
      case 'rdp_session_resume':
      case 'vnc_session_pause':
      case 'vnc_session_resume':
      case 'web_session_pause':
      case 'web_session_resume':
        sessions = sessions.map((s) =>
          s.kind === cmd.slice(0, 3) && s.name === args.name
            ? cmd.endsWith('_pause')
              ? { ...s, state: 'PAUSED', paused: { by: F.ACCOUNT, since_ms: Date.now() } }
              : { ...s, state: 'READY', paused: null }
            : s,
        )
        void emit('sessions', sessions)
        return null
      case 'rdp_session_takeover':
      case 'vnc_session_takeover':
      case 'web_session_takeover': {
        const agent = agents.find((a) => a.conversation === args.conversation)
        if (!agent) throw { code: 'session_failed', data: { kind: 'unknown_conversation', detail: 'The conversation is not an agent of this window.' } }
        let previous: string | null = null
        sessions = sessions.map((s) => {
          if (s.kind !== cmd.slice(0, 3) || s.name !== args.name) return s
          previous = s.holder?.id ?? null
          return { ...s, holder: { kind: 'agent', id: agent.conversation.slice(0, 8), cli: agent.cli, terminal: agent.terminal }, lease_left_secs: 600 }
        })
        void emit('sessions', sessions)
        return previous
      }
      case 'rdp_session_disconnect':
      case 'vnc_session_disconnect':
      case 'web_session_disconnect':
        D.endSession(String(args.name), 'the user disconnected the session')
        // A session's tunnel closes with it; one of a web session that is still being opened is stopped.
        sessions = sessions.filter((s) => !((s.kind === cmd.slice(0, 3) || (cmd !== 'rdp_session_disconnect' && s.kind === 'tunnel')) && s.name === args.name))
        void emit('sessions', sessions)
        return null
      case 'rdp_view_open':
      case 'vnc_view_open':
      case 'web_view_open': {
        const kind = cmd.slice(0, 3)
        const row = sessions.find((s) => s.kind === kind && s.name === args.name)
        if (!row?.desktop) throw { code: 'session_failed', data: { kind: 'no_session', detail: `There is no ${kind.toUpperCase()} session '${String(args.name)}'.` } }
        const channel = args.onFrame as { onmessage: (m: unknown) => void }
        const view = D.openView(row.name, row.desktop, row.host, (m) => channel.onmessage(m), kind === 'web' ? 'web' : kind === 'vnc' ? 'x11' : 'windows')
        return { view, width: row.desktop.width, height: row.desktop.height, control: row.paused ? 'user' : 'agent' }
      }
      case 'view_shown_note':
        return null
      case 'rdp_view_ack':
      case 'vnc_view_ack':
      case 'web_view_ack':
        D.ack(Number(args.view), Number(args.count))
        return null
      case 'rdp_view_close':
      case 'vnc_view_close':
      case 'web_view_close':
        D.closeView(Number(args.view))
        return null
      case 'rdp_view_input':
      case 'vnc_view_input':
      case 'web_view_input': {
        const row = sessions.find((s) => s.kind === cmd.slice(0, 3) && s.name === args.name)
        if (!row?.paused) throw { code: 'session_failed', data: { kind: 'not_paused', detail: 'The user does not have control of this session.' } }
        return D.input(args.events as RdpInput[])
      }
      case 'approvals_pending':
        return asksHere(args) ? holds : []
      case 'approval_decide':
        {
          const late = endedHolds.find((h) => h.id === args.id)
          if (late) {
            void emit('approvals-ended', endedHolds, askCore ?? undefined)
            void emit('approvals', holds, askCore ?? undefined)
          }
          if (late) throw { code: 'approval_ended', data: { state: late.state, reason: late.reason, ended_ms: late.ended_ms } }
        }
        endHold(args.id, args.decision === 'approve' ? 'approved' : 'cancelled', 'panel')
        return null
      case 'approvals_ended':
        return asksHere(args) ? endedHolds : []
      // A core that is not the active one (a command's `coreId`) has its own lists: none in the preview, except under
      // `askcore=wss`, where the WSS core has a launch of Claude Code of its own, not guarded, two sessions (the first
      // SSH session and the RDP desktop ai-win-app01, which the person controls there: its tab with coretabs=1) and the first display session.
      case 'agents_list':
        return ownLists(args) ? agents : askCore === args.coreId ? agents.slice(0, 1).map((a) => ({ ...a, guard: 'not_guarded' as const })) : []
      case 'sessions_list':
        return ownLists(args)
          ? sessions
          : askCore === args.coreId
            ? [
                sessions[0],
                ...sessions
                  .filter((s) => s.kind === 'rdp' && s.name === 'ai-win-app01')
                  .map((s) => ({ ...s, state: 'PAUSED', paused: { by: F.ACCOUNT, since_ms: Date.now() - 45_000 } })),
              ].filter(Boolean)
            : []
      case 'session_pause':
      case 'session_resume':
        sessions = sessions.map((s) => (s.name === args.name ? { ...s, paused: cmd === 'session_pause' ? { by: F.ACCOUNT, since_ms: Date.now() } : null } : s))
        void emit('sessions', sessions)
        return null
      case 'session_disconnect':
        sessions = sessions.filter((s) => s.name !== args.name)
        void emit('sessions', sessions)
        return null
      case 'audit_page':
        return auditPage(args.filter as AuditFilter, args.before as number | null, Number(args.limit), args.after as number | null)
      case 'audit_facets':
        if (!mergedRecords.length) return F.auditFacets
        return {
          ...F.auditFacets,
          head_seq: 160 + mergedRecords.length,
          servers: [...F.auditFacets.servers, ...mergedRecords.flatMap((r) => (r.data.context ? [{ server: (r.data.context as { server: string }).server, host_ids: [r.host!], last: r.ts, records: 1 }] : []))],
          kinds: [...F.auditFacets.kinds, ...[...new Set(mergedRecords.map((r) => r.kind))].filter((k) => !F.auditFacets.kinds.some((x) => x.kind === k)).map((kind) => ({ kind, count: 1 }))],
        }
      case 'audit_verify':
        if (q.get('auditcheck') === 'broken') return { ok: false, count: 0, last_seq: 0, last_hash: '', record: 87, kind: 'broken_hash', error: null }
        if (q.get('auditcheck') === 'unread') return { ok: false, count: 0, last_seq: 0, last_hash: '', record: null, kind: null, error: 'Permission denied (os error 13)' }
        // An empty log verifies as empty, so the integrity line and the empty list say the same.
        return empty
          ? { ok: true, count: 0, last_seq: 0, last_hash: '', record: null, kind: null, error: null }
          : { ok: true, count: 160, last_seq: 160, last_hash: 'fakehash0160', record: null, kind: null, error: null }
      case 'tools_status':
        return toolsStatus()
      case 'tools_retry':
        // Without a login the application refuses before it starts anything (no `starting`).
        if (toolsRetry === 'refused') throw { code: 'login_required' }
        // The tools run and their log cannot be written: the state stays `ready` while it is tried.
        if (auditLog) {
          if (toolsRetry === 'busy') return await new Promise(() => {})
          await new Promise((r) => setTimeout(r, 300))
          if (toolsRetry === 'ok') auditLog = null
          void emit('tools-status', toolsStatus())
          return toolsStatus()
        }
        // While it runs the application says `starting`; the answer is the new state.
        void emit('tools-status', { state: 'starting' })
        if (toolsRetry === 'busy') return await new Promise(() => {})
        await new Promise((r) => setTimeout(r, 300))
        if (toolsRetry === 'ok') {
          void emit('tools-status', { state: 'ready' })
          return { state: 'ready' }
        }
        void emit('tools-status', toolsStatus())
        return toolsStatus()
      case 'sync_status':
      case 'sync_send_now':
        return F.sync(syncState)
      case 'incidents_list':
        // Narrowed to a workspace: the incidents of every second one, and the numbers of all beside them.
        if (args.workspace) {
          const inside = incidents.filter((_, i) => i % 2 === 0)
          const open = inside.filter((i) => i.state.state === 'open')
          return { open: open.length, total: inside.length, revision: incidents.length, all: counts(), incidents: args.filter === 'open' ? open : inside }
        }
        return { ...counts(), incidents: args.filter === 'open' ? incidents.filter((i) => i.state.state === 'open') : incidents }
      case 'incidents_counts':
        return counts()
      case 'incident_confirm':
      case 'incident_dismiss': {
        const state = cmd === 'incident_confirm' ? 'confirmed' : 'dismissed'
        if (q.get('increfuse') === '1') throw { code: 'incident_decided', data: null }
        incidents = incidents.map((i) => (i.id === args.id ? { ...i, state: { state, by: F.ACCOUNT, at: new Date().toISOString() } } : i))
        decidedOnce.add(String(args.id))
        void emit('incidents', counts())
        return incidents.find((i) => i.id === args.id)
      }
      case 'incident_evidence': {
        const how = q.get('incevidence')
        // late: the hold is there before its incident.
        if (how === 'late' && evidenceAsked++ < 2) throw { code: 'incident_not_found', data: null }
        const i = incidents.find((x) => x.id === args.id)
        if (how === 'old') throw { code: 'unknown_command', data: { detail: 'not shown to the person' } }
        if (how === 'gone') return { state: 'unavailable', reason: 'earlier_run' }
        if (i?.state.state !== 'open' || decidedOnce.has(String(args.id))) return { state: 'unavailable', reason: 'decided' }
        const value = F.evidenceValues[String(args.id)] ?? heldMessagesMock.values[String(args.id)]
        if (!i.excerpt || !value) return { state: 'unavailable', reason: 'not_kept' }
        // `strange`: a long line, a value of two lines, and characters that are not seen.
        const v = how === 'strange' ? `${value}\n\u202Esecond\u200Bline` : value
        const { text, marker } = i.excerpt
        const before = `${how === 'strange' ? `\u001b[31mred\u001b[0m ${'a-long-line-without-a-space/'.repeat(14)}\r\n` : ''}${text.slice(0, marker.start)}`
        return { state: 'available', excerpt: before + v + text.slice(marker.end), value: how === 'noplace' ? null : { start: before.length, end: before.length + v.length }, value_cut: how === 'cut', cut_start: how === 'strange', cut_end: how === 'cut', first_line: i.excerpt.first_line }
      }
      case 'incident_reopen': {
        const decided = incidents.find((i) => i.id === args.id)
        if (!decided) throw { code: 'incident_not_found', data: null }
        if (decided.state.state === 'open' || decided.state.at !== args.decidedAt) throw { code: 'incident_decision_changed', data: null }
        incidents = incidents.map((i) => (i.id === args.id ? { ...i, state: { state: 'open' } } : i))
        void emit('incidents', counts())
        return incidents.find((i) => i.id === args.id)
      }
      default:
        console.warn(`preview: no mock for ${cmd}`)
        return null
    }
  },
  { shouldMockEvents: true },
)

/** winsession=…: with a disconnected display session of the Windows computer linked over WSS (cores=windows), the
 *  steps of opening its Windows session over Remote Desktop, up to the state named. */
async function winScenario(): Promise<void> {
  if (!winParam) return
  const click = (id: string) => document.querySelector<HTMLElement>(`[data-testid=${id}]`)?.click()
  if (winParam.startsWith('closed-')) {
    // The connection was open and closed by itself.
    winPublish(shownCore() ?? 'local', { state: 'closed', reason: winParam.slice(7), detail: null })
    await until(() => document.querySelector('[data-testid=windows-session-outcome]'))
    return
  }
  await until(() => document.querySelector('[data-testid=windows-session-open]'))
  click('windows-session-open')
  await until(() => document.querySelector('[data-testid=windows-session-confirm]'))
  if (winParam === 'confirm') return
  await decide('windows-session-confirm-ok')
  if (winParam === 'password' || winParam === 'certificate') await until(() => document.querySelector('[data-testid=rdp-prompt]'))
  else if (winParam === 'opening') await until(() => document.querySelector('[data-windows-session=opening]'))
  else if (winParam.startsWith('logon-')) await until(() => document.querySelector('[data-logon-held]'))
  else if (winParam === 'waiting') await until(() => document.querySelector('[data-windows-session=open]'))
  else if (winParam === 'held') await until(() => document.querySelector('[data-testid=windows-session-held]') && document.querySelector('[data-testid=display-view][data-state=running]'))
  else await until(() => document.querySelector('[data-testid=windows-session-outcome]'))
  await new Promise((r) => setTimeout(r, 300))
}

const until = async (fn: () => unknown, ms = 5000) => {
  const end = performance.now() + ms
  while (!fn() && performance.now() < end) await new Promise((r) => setTimeout(r, 30))
}

const click = (testid: string) => document.querySelector<HTMLElement>(`[data-testid=${testid}]`)?.click()

/** The states of the work mode: the first-start choice, the settings, the confirmation, the restart. */
async function modeScenario(): Promise<void> {
  if (screen === 'mode-choice') {
    await until(() => document.querySelector('[data-testid=mode-choice]'))
    const choice = q.get('choice')
    if (choice === 'standalone' || choice === 'server') click(`mode-radio-${choice}`)
    await nextTick()
    if (choice === 'none' || q.get('submit') === '1') click('mode-continue')
    if (q.get('scroll') === 'end') {
      await nextTick()
      const main = document.querySelector('main')
      main?.scrollTo(0, main.scrollHeight)
    }
    return
  }
  if (dialog !== 'settings' && dialog !== 'mode-confirm' && dialog !== 'mode-restarting') return
  ui.settingsOpen = true
  await until(() => document.querySelector('[data-testid=settings-dialog]'))
  if (dialog === 'settings') return
  click(`work-mode-${standalone ? 'server' : 'standalone'}`)
  await nextTick()
  click('work-mode-change')
  await until(() => document.querySelector('[data-testid=mode-confirm]'))
  if (dialog === 'mode-restarting') await decide('mode-confirm-ok')
}

/**
 * The program of the Claude Code tab ends by itself, as the application reports it: the terminal's stream closes,
 * then `agent_ended`, then `agents` without the launch.
 */
async function endAgent(kind: string): Promise<void> {
  const end = F.agentEnds[kind]
  const ending = agents.find((a) => a.cli === 'claude')
  if (!end || !ending) return
  await until(() => workspace.tabs.some((t) => t.session.id === ending.terminal && t.session.state.status === 'running'))
  const session = workspace.tabs.find((t) => t.session.id === ending.terminal)?.session
  if (session) {
    session.term.write(F.AGENT_LAST_SCREEN)
    session.state.close = { reason: end.reason, exit_code: end.exit_code, signal: end.signal }
    session.state.status = 'ended'
  }
  const payload: AgentEnded = { terminal: ending.terminal, conversation: ending.conversation, cli: ending.cli, ...end }
  await emit('agent_ended', payload)
  agents = agents.filter((a) => a !== ending)
  await emit('agents', agents)
}

async function workspaceScenario(): Promise<void> {
  // A window of tabs has no start screen and opens nothing: its tabs come from the window process.
  if (tabWindowsMock.own !== 'main') {
    await until(() => document.querySelector('.shell'))
    return
  }
  await tabWindowsMock.start()
  await until(() => document.querySelector('[data-testid=start-screen]'))
  // start=1: the window as it opens, with the start screen (with lastagent, agentdir and clis for what it says).
  if (q.get('start') === '1') {
    if (q.get('dialog') === 'agent') ui.agentStartOpen = true
    // A view opened before any terminal is the only tab (job-x3ac).
    const only = q.get('view')
    if (only === 'audit' || only === 'incidents') showView(only)
    return
  }
  const tabset = team.length ? ['own', ...team.map(([cli]) => `team-${cli}`), 'own'] : q.get('tabset')?.split(',')
  for (const kind of tabset ?? []) {
    if (kind.startsWith('team-')) {
      const cli = kind.slice(5) as AgentCli
      openAgentTab(cli, F.TEAM[cli].directory)
      continue
    }
    if (kind === 'claude') openAgentTab('claude', '~/projects/demo-site')
    else if (kind === 'claude-long') openAgentTab('claude', '~/projects/customer-portal-backend')
    else if (kind === 'copilot') openAgentTab(thirdCli, '~/projects/demo-infra')
    else if (kind === 'view') openSessionTab('ssh-2')
    else if (kind === 'web') openDesktopTab('user-web-storage-administration-panel-prod-01-8006', 'web')
    else openTab()
  }
  if (!tabset) openTab()
  if (x11Param?.startsWith('nodisplay')) void emit('core-x11-notice', { kind: 'no_display', trust: x11Param.endsWith('trusted') ? 'trusted' : 'untrusted' }, F.coreSsh.id)
  if (!tabset) {
    openAgentTab('claude', '~/projects/demo-site')
    openAgentTab(thirdCli, '~/projects/demo-infra')
    openSessionTab(q.get('appliance') ? F.applianceRow.name : 'ssh-2')
  }
  if (q.get('tabs') === 'many' || q.get('tabs') === 'crowd') for (let i = 0; i < 8; i++) openTab()
  if (q.get('coretabs') === '1') {
    // Tabs opened while the other core was active: they keep it.
    const other = coresList.active === F.coreWss.id ? 'local' : F.coreWss.id
    const shown = shownCore()
    setShownCore(other)
    openTab()
    openAgentTab('claude', '~/projects/jump-tools')
    openDesktopTab('ai-win-app01', 'rdp', other)
    setShownCore(shown)
  }
  if (q.get('tabs') === 'mixed' || q.get('tabs') === 'crowd') {
    // Every kind of tab, with long titles, in the order a working day opens them.
    openDesktopTab('ai-win-app01', 'rdp')
    openTab()
    openSessionTab('ai-build-01-vnc-5901')
    openDesktopTab('ai-web-admin-example-test', 'web')
    openDesktopTab('ai-build-01-vnc-5901', 'vnc')
    openTab()
    openSessionTab('ai-127-0-0-1-vnc-5902')
  }
  if (q.get('tabs') === 'long') {
    openTab()
    openDesktopTab('user-web-storage-administration-panel-prod-01-8006', 'web')
    const name = 'storage-administration-panel-prod-02-8006-2'
    const kind = q.get('longtab') ?? 'web'
    if (kind === 'view') openSessionTab(`ai-ssh-${name}`)
    else if (kind === 'ssh') openPersonView(`user-${name}`, 'storage.example.test', shownCore())
    else openDesktopTab(`user-${kind}-${name}`, kind as 'web' | 'rdp' | 'vnc')
  }
  await nextTick()
  const last = Math.max(...workspace.tabs.map((t) => t.key), ...workspace.desktops.map((t) => t.key))
  const tab = q.get('tab') === 'last' ? { key: last } : workspace.tabs[Number(q.get('tab') ?? 1) - 1]
  if (tab) activate(tab.key)
  await new Promise((r) => setTimeout(r, 200))
  // The link to the core: the steps refused while no window was attached, the link's measurements.
  if (q.get('refused') === '1') await emit('core-refused-steps', { operator_window: 'none', steps: F.refusedSteps() })
  if (q.get('refused') === 'local') await emit('core-refused-steps', { operator_window: 'none', steps: F.refusedStepsLocal() })
  const quality = q.get('quality')
  if (quality)
    await emit(
      'link_quality',
      quality === 'slow'
        ? { rtt_ms: 412.6, frames_per_second: 2.4, kbit_per_second: 310.2, picture_level: 4, coarse: true }
        : { rtt_ms: 18.3, frames_per_second: 24.5, kbit_per_second: 2875.4, picture_level: 0, coarse: false },
    )

  const panel = q.get('panel')
  if (panel === 'approvals' || panel === 'sessions' || panel === 'sync') openSide(panel)
  const view = q.get('view')
  if (view === 'audit' || view === 'incidents') showView(view)
  const act = q.get('incact')
  if (view === 'incidents' && act) {
    const find = () => document.querySelector<HTMLElement>(`[data-testid=incident-row][data-attention=true] [data-testid=incident-${act === 'details' ? 'details-toggle' : act}]`)
    await until(find)
    find()!.click()
    await new Promise((r) => setTimeout(r, 200))
  }
  if (view === 'incidents' && q.get('incfilter') === 'all') {
    await until(() => document.querySelector('[data-testid=incidents-filter-all]'))
    click('incidents-filter-all')
    await until(() => document.querySelector('[data-testid=incident-row][data-state=confirmed]'))
  }
  const filters = q.get('filters')
  if (view === 'audit' && filters) {
    await until(() => document.querySelector('[data-testid=audit-filters-toggle]'))
    const toggle = document.querySelector<HTMLButtonElement>('[data-testid=audit-filters-toggle]')
    if (toggle && (toggle.getAttribute('aria-expanded') === 'true') !== (filters === 'open')) toggle.click()
  }
  const set = q.get('auditset')
  if (view === 'audit' && set) {
    await until(() => document.querySelector('[data-testid=audit-row]'))
    const first = { conversation: 'conv-demo-0001', server: 'web-01.example.test', period: 'week' as const }
    if (set === 'first') Object.assign(audit.sel, { ...first, period: 'hour' })
    if (set === 'all') Object.assign(audit.sel, { ...first, session: 'ssh-1', kinds: ['ssh_command_sent', 'ssh_command_result'], outcome: 'ok', text: 'exit code' })
    if (set === 'cluster') audit.sel.server = F.CLUSTER_ID
    if (set === 'session') openAudit({ session: 'ssh-2' })
    if (set === 'placed') audit.sel.kinds = ['kb_cluster_placed', 'kb_account_placed', 'kb_scope_extended', 'target_placed', 'target_scope_set', 'target_unplaced', 'target_deleted']
    if (set === 'tunnel') openAudit({ session: 'web-0000000000d1' })
    if (set === 'range') {
      Object.assign(audit.sel, { period: 'range', from: '2026-12-01T08:00' })
      await until(() => document.querySelector('[data-testid=audit-filter-to]'))
      const to = document.querySelector<HTMLInputElement>('[data-testid=audit-filter-to]')!
      to.value = '2026-11-30T08:00'
      to.dispatchEvent(new Event('change', { bubbles: true }))
    }
    await new Promise((r) => setTimeout(r, 200))
  }
  const outcome = q.get('outcome')
  if (view === 'audit' && outcome) {
    await until(() => document.querySelector('[data-testid=audit-row]'))
    const select = document.querySelector<HTMLSelectElement>('[data-testid=audit-filter-outcome]')
    if (select) {
      select.value = outcome
      select.dispatchEvent(new Event('change', { bubbles: true }))
      await new Promise((r) => setTimeout(r, 200))
    }
  }
  if (dialog === 'again') {
    // Answer the first question with a visibly fake value; the mock asks again.
    await until(() => document.querySelector('[data-testid=prompt-field]'))
    const field = document.querySelector<HTMLInputElement>('[data-testid=prompt-field]')
    if (field) field.value = 'fake-wrong-password'
    await decide('prompt-submit')
  }
  if (shownDesktop.state && (shownDesktop.kind === 'web' || ['agent', 'user', 'closed'].includes(shownDesktop.state))) {
    if (shownDesktop.kind === 'web' && shownDesktop.state === 'asked') services.askInPage = [itemKey(coresList.active, F.webQuestions.ask.id)]
    openDesktopTab(shownDesktop.name, shownDesktop.kind)
    // The desktop is drawn: four JPEG tiles and two raw rectangles, each acknowledged; a web page is one whole frame,
    // drawn again once the page follows the panel's size.
    await until(() => (workspace.desktops[0]?.desktop.stats.rects ?? 0) >= (shownDesktop.kind === 'web' ? 2 : 6))
    if (shownDesktop.kind === 'rdp') await powershellMock.scenario()
    if (shownDesktop.kind === 'web' && shownDesktop.state === 'select') {
      // The user clicked the page's drop-down: the window asks the page and draws its own list.
      workspace.desktops[0].desktop.onClick?.()
      await until(() => document.querySelector('[data-testid=web-select]'))
    }
    if (shownDesktop.state === 'closed' && q.get('endcode')) {
      D.endSession(shownDesktop.name, 'the core sent a message of the view that is not valid JSON', q.get('endcode')!)
      await until(() => workspace.desktops[0]?.desktop.state.status === 'ended')
    } else if (shownDesktop.state === 'closed') {
      if (shownDesktop.kind === 'web') D.endSession(shownDesktop.name, 'the user disconnected the session', 'client_disconnected')
      else if (shownDesktop.kind === 'vnc') D.endSession(shownDesktop.name, 'the VNC connection was closed (the stream ended)', 'connection_closed')
      else D.endSession(shownDesktop.name, 'the user logged off', 'server_ended')
      sessions = sessions.filter((s) => !(s.name === shownDesktop.name && (s.kind === shownDesktop.kind || s.kind === 'tunnel')))
      void emit('sessions', sessions)
      await until(() => workspace.desktops[0]?.desktop.state.status === 'ended')
    }
  }
  const webclip = q.get('webclip')
  if (webclip) {
    const { desktop } = workspace.desktops[0]
    await until(() => desktop.interactive)
    const canvas = document.querySelector<HTMLCanvasElement>('[data-testid=desktop-canvas]')!
    canvas.focus()
    if (webclip === 'paste-large') {
      const clipboardData = new DataTransfer()
      clipboardData.setData('text/plain', 'x'.repeat(1024 * 1024 + 1))
      canvas.dispatchEvent(new ClipboardEvent('paste', { clipboardData, bubbles: true, cancelable: true }))
    } else {
      // A script's key is not a press of the person: `noteInput` stands in, as in the self-test.
      desktop.copyGate.noteInput(performance.now())
      D.copiedIn(shownDesktop.name)
    }
    await until(() => document.querySelector('[data-testid=desktop-problem]'))
  }
  // The downloads the web session keeps, in every state of a row: not saved, being saved, saved, refused because the
  // file is already there; save=1 saves the first one through the system's save dialog.
  if (desktopParam === 'web-downloads') {
    await until(() => document.querySelectorAll('[data-testid=web-download]').length === F.webDownloads.length)
    const core = workspace.desktops[0].desktop.core
    const at = (i: number, transfer: string, dest: string, state: 'running' | 'done' | 'failed', sent: number) => {
      const d = F.webDownloads[i]
      fileStore.saving[downloadKey(core, F.WEB_NAME, d.id)] = { transfer, dest }
      fileStore.transfers[transferKey(core, transfer)] = {
        core, transfer, direction: 'get', name: d.name, size: d.size, sent, state,
        error: state === 'failed' ? { code: 'destination_exists', data: {} } : null,
      }
    }
    at(1, 'get-demo-2', '/home/demo/Downloads/audit-export-full-2026-q4.zip', 'running', 15_728_640)
    at(2, 'get-demo-3', '/home/demo/Downloads/invoice-2026-11.pdf', 'done', 312_444)
    at(3, 'get-demo-4', '/home/demo/Downloads/backup-config.json', 'failed', 0)
    if (q.get('save') === '1') {
      await nextTick()
      const save = document.querySelector<HTMLButtonElement>('[data-testid=web-download][data-id=dl-1] [data-testid=web-download-save]')
      save?.focus()
      save?.click()
      await until(() => document.querySelector('[data-testid=web-download][data-id=dl-1][data-state=done]'))
    }
  }
  // The page's file chooser with files named (files=chosen), being sent (files=sending), or one refused (files=failed).
  if ((dialog === 'web-file' || dialog === 'web-files') && q.get('files')) {
    await until(() => document.querySelector('[data-testid=web-file-choose]'))
    click('web-file-choose')
    await until(() => document.querySelector('[data-testid=web-file-chosen]'))
    if (q.get('files') !== 'chosen') {
      document.querySelector<HTMLButtonElement>('[data-testid=web-prompt-files-upload]')?.click()
      await until(() => document.querySelector(q.get('files') === 'failed' ? '[data-testid=web-file-failed]' : '[data-testid=web-file-progress]'))
    }
  }
  // A display session in a tab: opened by the window's place event, as `display_open` does; ended=just ended.
  if (displayParam && !displayWindow) {
    await emit(DISPLAY_PLACE_EVENT, { core: shownCore() ?? 'local', name: F.DISPLAY_AGENT, program: 'gedit', place: 'tab', window: null })
    await until(() => workspace.desktops.some((d) => d.kind === 'display'))
    const tab = workspace.desktops.find((d) => d.kind === 'display')!
    if (!displayAway) await until(() => (tab.desktop.stats.rects ?? 0) >= 6)
    else await until(() => tab.desktop.state.status === 'error')
    if (displayState === 'disconnected') await winScenario()
    if (displayState === 'ended') {
      D.endSession(F.DISPLAY_AGENT, 'the display session ended with its conversation', 'ended')
      displays = displays.filter((v) => v.name !== F.DISPLAY_AGENT)
      void emit('display_sessions', displays)
      await until(() => document.querySelector('[data-testid=display-view][data-state=ended]'))
    }
  }
  if (dialog === 'agent') ui.agentStartOpen = true
  if (dialog === 'shortcuts') ui.shortcutsOpen = true
  if (dialog === 'disconnect') {
    openSide('sessions')
    await until(() => document.querySelector('[data-testid=session-menu]'))
    pressInRowMenu(document.querySelector<HTMLElement>('[data-testid=session-row]'), 'session-disconnect')
  }
  // rowmenu=<name>: the menu of that session's row, open; rowdetails=<name>: its closed part, unfolded.
  for (const [param, press] of [['rowmenu', '[data-testid=session-menu]'], ['rowdetails', 'summary']] as const) {
    const name = q.get(param)
    if (!name) continue
    openSide('sessions')
    const row = `[data-testid=session-row][data-name="${name}"]`
    await until(() => document.querySelector(row))
    await new Promise((r) => setTimeout(r, 200))
    document.querySelector(`${row} ${press}`)?.scrollIntoView({ block: 'center' })
    await new Promise((r) => setTimeout(r, 100))
    document.querySelector<HTMLElement>(`${row} ${press}`)?.click()
  }
  if (q.get('tablist') === '1') {
    await until(() => document.querySelector('[data-testid=tab-list]'))
    document.querySelector<HTMLButtonElement>('[data-testid=tab-list]')?.click()
  }
  if (q.get('menu') === 'tools') {
    await until(() => document.querySelector('[data-testid=bar-menu]'))
    document.querySelector<HTMLButtonElement>('[data-testid=bar-menu]')?.click()
  }
  if (q.get('menu') === 'new') {
    await until(() => document.querySelector('[data-testid=bar-new]'))
    document.querySelector<HTMLButtonElement>('[data-testid=bar-new]')?.click()
  }
  // `tip=mode`: the hint of the work mode in the status bar shown, where the hint is a popover (tooltip.ts); elsewhere
  // it is a title.
  if (q.get('tip') === 'mode') {
    await until(() => document.querySelector('[data-testid=work-mode-indicator]'))
    const tip = document.querySelector('[data-testid=work-mode-indicator]')?.getAttribute('interestfor')
    if (tip) document.getElementById(tip)?.showPopover()
  }
  if (toast === 'incident') {
    incidents = [{ ...incidents[0], id: 'inc-demo-0003', detected_at: new Date().toISOString() }, ...incidents]
    void emit('incidents', counts())
  }
  await endAgent(q.get('agentend') ?? '')
  if (panel === 'sessions' && q.get('scroll') === 'display') {
    await until(() => document.querySelector('[data-testid=display-row]'))
    const row = document.querySelector<HTMLElement>('[data-testid=display-row]')!
    for (let p = row.parentElement; p; p = p.parentElement) {
      if (/(auto|scroll)/.test(getComputedStyle(p).overflowY) && p.scrollHeight > p.clientHeight) {
        const head = p.querySelector<HTMLElement>('.panel-head')?.getBoundingClientRect().height ?? 0
        p.scrollTop += row.getBoundingClientRect().top - p.getBoundingClientRect().top - head - 8
        break
      }
    }
  }
  if (panel === 'sessions' && q.get('scroll') === 'agents') {
    await until(() => document.querySelector('[data-testid=sessions-agent]'))
    // Only the panel's own scroller moves (scrollIntoView would also move the clipped page around it).
    for (let p = document.querySelector('[data-testid=sessions-agent]')?.parentElement; p; p = p.parentElement) {
      if (/(auto|scroll)/.test(getComputedStyle(p).overflowY) && p.scrollHeight > p.clientHeight) {
        p.scrollTop = p.scrollHeight
        break
      }
    }
  }
  const rowDialog =
    dialog === 'takeover' || dialog === 'disconnect-rdp' ? 'rdp' : dialog === 'takeover-vnc' || dialog === 'disconnect-vnc' ? 'vnc' : dialog === 'disconnect-web' ? 'web' : null
  const rowScroll = panel === 'sessions' && ['rdp', 'vnc', 'tunnel', 'web'].includes(q.get('scroll') ?? '') ? q.get('scroll') : null
  if (rowDialog || rowScroll) {
    const kind = rowDialog ?? rowScroll
    openSide('sessions')
    await until(() => document.querySelector(`[data-testid=session-row][data-kind=${kind}]`))
    const row = document.querySelector<HTMLElement>(`[data-testid=session-row][data-kind=${kind}]`)!
    for (let p = row.parentElement; p; p = p.parentElement) {
      if (/(auto|scroll)/.test(getComputedStyle(p).overflowY) && p.scrollHeight > p.clientHeight) {
        // Below the panel's sticky head, which would cover the row's first line.
        const head = p.querySelector<HTMLElement>('.panel-head')?.getBoundingClientRect().height ?? 0
        p.scrollTop += row.getBoundingClientRect().top - p.getBoundingClientRect().top - head - 8
        break
      }
    }
    if (dialog === 'takeover' || dialog === 'takeover-vnc') pressInRowMenu(row, 'session-takeover')
    if (dialog === 'disconnect-rdp' || dialog === 'disconnect-vnc' || dialog === 'disconnect-web') pressInRowMenu(row, 'session-disconnect')
  }
  if (auditLog || (toolsParam && toolsParam in F.toolsFailures)) {
    await until(() => document.querySelector('[data-testid=tools-failed]'))
    if (q.get('toolsdetail') === 'open') document.querySelector<HTMLDetailsElement>('.tools-failed-details')!.open = true
    if (toolsRetry) {
      click('tools-retry')
      if (toolsRetry !== 'busy') await new Promise((r) => setTimeout(r, 500))
    }
  }
  await heldMessagesMock.scenario()
  if (toast === 'ended' || toast === 'ended-late') {
    if (!holds.length) {
      holds = [F.hold]
      void emit('approvals', holds, askCore ?? undefined)
      await new Promise((r) => setTimeout(r, 100))
    }
    if (toast === 'ended') endHold(holds[0].id, 'timed_out', 'no_answer')
    else {
      endHoldUnseen()
      await until(() => document.querySelector('[data-testid=hold-approve]:not([aria-disabled=true])'))
      await decide('hold-approve')
      await new Promise((r) => setTimeout(r, 700))
    }
  }
  if (toast === 'ended-many') await endsMany()
  const turned = q.get('turn')
  if (turned === 'held') {
    prompts = F.prompts('password')
    void emit('ssh-prompts', prompts, askCore ?? undefined)
    await until(() => document.querySelector('[data-testid=prompt-field]'))
    type('prompt-field', 'fake-password-0001')
    prompts = { questions: [], notices: [] }
    void emit('ssh-prompts', prompts, askCore ?? undefined)
    await until(() => document.querySelector('[data-testid=keyboard-hold][open]'))
  }
  if (turned === 'calm' || turned === 'tab') {
    await new Promise((r) => setTimeout(r, 300))
    if (turned === 'calm') {
      rdpPrompts = [F.rdpQuestions.password]
      void emit('rdp-prompts', { questions: rdpPrompts }, askCore ?? undefined)
    } else {
      prompts = placed(F.prompts('password'), 'agent')
      void emit('ssh-prompts', prompts, askCore ?? undefined)
    }
    await until(() => turn.key !== null)
    turn.calm = true
  }
  if (q.get('settling') === '1')
    for (const b of document.querySelectorAll<HTMLElement>('[data-testid=hold-approve], [data-testid=handover-grant], [data-testid$=prompt-accept]')) {
      b.setAttribute('aria-disabled', 'true')
      b.dataset.settling = 'true'
    }
  if (toast === 'sync') void emit('sync', F.sync('offline'))
  if (toast === 'notice') {
    prompts = placed(F.notices)
    void emit('ssh-prompts', prompts, askCore ?? undefined)
  }
}

/** Types into a field as a person would, so the page's own input handlers run (fake values only). */
/** Presses a button of ui/ApproveButton.vue as a person does: in a small window it shows the rest of its question first. */
async function decide(testid: string): Promise<void> {
  const b = () => document.querySelector<HTMLElement>(`[data-testid=${testid}]`)
  for (let n = 0; n < 40; n++) {
    await new Promise((r) => setTimeout(r, 40))
    await until(() => b()?.getAttribute('aria-disabled') !== 'true')
    const shows = b()?.dataset.step === 'show'
    b()?.click()
    if (!shows) return
  }
}

function type(testid: string, value: string): void {
  const f = document.querySelector<HTMLInputElement | HTMLTextAreaElement>(`[data-testid=${testid}]`)
  if (!f) return
  f.value = value
  f.dispatchEvent(new Event('input', { bubbles: true }))
}

/** The steps of the registration (`setup=…`), on the screen or in the dialog. */
async function setupScenario(): Promise<void> {
  const setup = q.get('setup')
  if (!setup) return
  await until(() => document.querySelector('[data-testid=core-register]'))
  const kind =
    setup === 'local-missing' ? 'local' : setup.startsWith('ssh') || (setup.startsWith('install-') && !setup.startsWith('install-rdp')) ? 'ssh' : setup.startsWith('rdp') || setup.startsWith('install-rdp') ? 'rdp' : setup === 'choose-missing' ? null : 'wss'
  if (kind) click(`core-kind-radio-${kind}`)
  await nextTick()
  click('core-register-submit')
  if (kind === 'local' || !kind) return
  await until(() => document.querySelector(`[data-testid=core-register][data-step=${kind}]`))
  if (setup === 'wss-errors' || setup === 'rdp-errors') {
    click('core-register-submit')
    return
  }
  if (setup.startsWith('install-')) {
    await installScenario(setup)
    return
  }
  if (setup === 'rdp-link') {
    type('core-rdp-host', 'win11.example.test')
    type('core-rdp-account', 'tester')
    type('core-rdp-name', 'Windows test computer')
    click('core-register-submit')
    // The quiet check cannot tell over RDP whether the core is there: the core is added without the sign-in to check.
    await until(() => document.querySelector('[data-testid=core-install][data-reason=rdp_check]'))
    click('core-install-skip')
    await until(() => document.querySelector('[data-testid=core-register-busy]'))
    // The window's RDP link asks under the new core's id, as rdp_link.rs does.
    const ask = F.rdpLinkQuestions[q.get('rdplink') === 'password' ? 'password' : 'unknown']
    rdpPrompts = [ask]
    void emit('rdp-prompts', { questions: rdpPrompts }, F.coreRdp.id)
    await until(() => document.querySelector('[data-testid=rdp-prompt]'))
  }
  if (setup === 'ssh-warn' || setup === 'ssh-folded') {
    if (setup === 'ssh-warn') document.querySelector<HTMLDetailsElement>('[data-testid=core-more]')!.open = true
    document.querySelector<HTMLInputElement>('[data-testid=core-x11-choice][data-value=trusted]')?.click()
    click('core-forward-agent')
    type('core-destination', 'deploy@build-01.example.test')
  }
  if (setup === 'ssh-link' || setup === 'ssh-link-compatible') {
    type('core-destination', 'deploy@build-01.example.test')
    type('core-options', 'Port=2222')
    click('core-register-submit')
  }
  if (setup === 'wss-filled' || setup === 'wss-wrong' || setup === 'pairing') {
    type('core-host', 'jump.example.test')
    type('core-account', 'operator')
    type('core-name', 'Jumphost of the operations team')
    // A visibly fake code, typed as the core shows it.
    type('core-code', 'FAKE-C0DE-0000-0001')
    if (setup !== 'wss-filled') click('core-register-submit')
  }
}

/** The stage of the installation view, once it shows it. */
const installAt = (stage: string, extra = '') => until(() => document.querySelector(`[data-testid=core-install][data-stage=${stage}]${extra}`))

/** The installation of a core (`setup=install-…`): the SSH step (or the RDP one) sent, then the steps to the state. */
async function installScenario(setup: string): Promise<void> {
  const rdp = setup.startsWith('install-rdp')
  if (rdp) {
    type('core-rdp-host', 'win11.example.test')
    type('core-rdp-account', 'tester')
  } else type('core-destination', 'deploy@build-01.example.test')
  click('core-register-submit')
  if (setup.startsWith('install-probing')) {
    await until(() => document.querySelector('[data-testid=core-register-busy][data-busy=probe]'))
    return
  }
  await until(() => document.querySelector('[data-testid=core-install]'))
  const primary = () => decide('core-install-primary')
  const choose = async (k: string) => {
    document.querySelector<HTMLInputElement>(`[data-testid=core-install-radio-${k}]`)?.click()
    await nextTick()
  }
  switch (setup) {
    case 'install-login':
    case 'install-unreachable':
      return void (await installAt('probe'))
    case 'install-login-asking': {
      await installAt('probe')
      await primary()
      await until(() => document.querySelector('[data-testid=core-install-busy][data-busy=login]'))
      const question: SshLinkQuestion = {
        id: 501,
        core: 'install:build-01.example.test',
        kind: 'password',
        text: "deploy@build-01.example.test's password:",
        fingerprint: null,
        purpose: 'PartnerIT core installation ssh deploy@build-01.example.test',
        yes_no: false,
      }
      linkPrompts = [...linkPrompts, question]
      void emit('ssh-link-prompt', question)
      return void (await until(() => document.querySelector('[data-testid=ssh-link-prompt]')))
    }
    case 'install-question':
      return void (await installAt('question'))
    case 'install-question-missing':
      await installAt('question')
      await primary()
      return void (await until(() => document.querySelector('[data-testid=core-install-choice-missing]')))
    case 'install-question-unknown':
      await installAt('question')
      await choose('elevated_login')
      await until(() => document.querySelector('[data-testid=core-install-admin]'))
      type('core-install-admin', 'admin')
      return
    case 'install-checked':
      // The check needed a login; its answer, when one comes back to it.
      await primary()
      await installAt('plan')
      click('core-install-back')
      return void (await installAt('probe', '[data-reason=checked]'))
    case 'install-plan-routes':
      await installAt('plan')
      return click('core-install-route-change')
    case 'install-plan':
    case 'install-file':
    case 'install-instructions':
      return void (await installAt(setup === 'install-instructions' ? 'instructions' : 'plan'))
    case 'install-plan-user':
      await installAt('plan')
      click('core-install-change')
      await installAt('question')
      await choose('user')
      await primary()
      return void (await installAt('plan', ' [data-install=user]'))
    case 'install-file-unverified':
    case 'install-file-unsigned':
      await installAt('plan')
      click('core-install-pick')
      await until(() => document.querySelector('[data-testid=core-install-unverified]'))
      if (setup === 'install-file-unverified') return
      click('core-install-pick-sums')
      return void (await until(() => document.querySelector('[data-testid=core-install-problem]')))
    case 'install-unsigned':
    case 'install-bad-signature':
      return void (await until(() => document.querySelector('[data-testid=core-install-problem]')))
    case 'install-su':
      await installAt('question')
      await choose('elevated_su')
      await primary()
      await installAt('plan', ' [data-install=elevated_su]')
      await primary()
      return void (await until(() => document.querySelector('[data-testid=core-install-sudo] [data-testid=prompt-field]')))
    case 'install-rdp-check':
      return void (await installAt('probe'))
    case 'install-rdp-waiting':
    case 'install-rdp-waiting-late':
      await primary()
      return void (await until(() => document.querySelector('[data-testid=core-install-busy][data-busy=rdp]')))
    case 'install-rdp-password': {
      await primary()
      await until(() => document.querySelector('[data-testid=core-install-busy][data-busy=rdp]'))
      const core = 'install:rdp:win11.example.test'
      rdpPrompts = [{ ...F.rdpLinkQuestions.password, id: 9101, session: core, purpose: 'PartnerIT link tester@win11.example.test:3389' }]
      void emit('rdp-prompts', { questions: rdpPrompts }, core)
      return void (await until(() => document.querySelector('[data-testid=rdp-prompt]')))
    }
    case 'install-rdp-question':
      await primary()
      await installAt('question')
      await choose('elevated_login')
      await until(() => document.querySelector('[data-testid=core-install-admin]'))
      type('core-install-admin', 'LAB\\admin')
      return
    case 'install-rdp-plan':
      await primary()
      return void (await installAt('plan'))
    case 'install-rdp-logon-ended':
    case 'install-rdp-start-failed':
      await primary()
      return void (await installAt('probe', '[data-reason=rdp_failed]'))
  }
  // Through the UAC prompt: the sign-in, the question, the UAC prompt's way chosen, the plan, then the run.
  const uac = F.uacScenario(setup)
  if (uac) {
    await primary()
    await installAt('question')
    if (uac === 'question') return
    await choose('elevated_uac')
    await primary()
    await installAt('plan', ' [data-install=elevated_uac]')
    if (uac === 'plan') return
    await primary()
    if (uac === 'consent' || uac === 'credentials' || uac === 'accept') return void (await until(() => document.querySelector('[data-testid=core-install-uac][data-view=running]')))
    if (uac === 'silent' || uac === 'accepted') return void (await until(() => document.querySelector('[data-testid=core-install-uac-note]')))
    return void (await installAt('outcome'))
  }
  // The runs: from the plan, Install.
  if (['install-rdp-consent', 'install-rdp-done', 'install-rdp-run-start-failed'].includes(setup)) await primary()
  await installAt('plan')
  await primary()
  if (setup === 'install-running') return void (await until(() => document.querySelector('[data-testid=core-install-step][data-state=running]')))
  if (setup === 'install-sudo') return void (await until(() => document.querySelector('[data-testid=core-install-sudo] [data-testid=prompt-field]')))
  if (setup === 'install-cancelled') {
    await until(() => document.querySelector('[data-testid=core-install-step][data-state=running]'))
    click('core-install-cancel')
  }
  await installAt('outcome')
  // Back in the plan after a run that stopped half way.
  if (setup === 'install-failed-plan') {
    click('core-install-show-plan')
    await installAt('plan')
  }
}

/** The list of cores in the settings and its questions (`dialog=cores`, `core-add`, `core-remove…`, `core-repair`). */
/** Opens the menu of a core's row as a person does: with its button in view, and time to see it before an item is chosen. */
async function openRowMenu(row: HTMLElement | null): Promise<void> {
  const button = row?.querySelector<HTMLElement>('[data-testid=core-row-menu]')
  button?.scrollIntoView({ block: 'nearest' })
  button?.click()
  await nextTick()
}

async function coresScenario(): Promise<void> {
  if (!dialog || !(dialog === 'cores' || dialog.startsWith('core-'))) return
  if (dialog === 'core-question') {
    // Another window proved the pairing code (fake key and window id); the page is to confirm or decline it.
    const ask = (n: number) =>
      void emit('core-question', {
        id: `q-pairing-${n}`,
        kind: 'pairing',
        core: null,
        session: null,
        payload: { key: 'FAKE-window-key-not-real', window: `window-0000-fake-${n}`, transport: n === 1 ? 'wss' : 'local', answerWithinMs: within(118_000) },
      })
    ask(1)
    if (q.get('questions') === '2') ask(2)
    await until(() => document.querySelector('[data-testid=core-question]'))
    return
  }
  ui.settingsSection = 'cores'
  ui.settingsOpen = true
  await until(() => document.querySelector('[data-testid=cores-setting]'))
  await new Promise((r) => setTimeout(r, 100))
  if (dialog === 'core-add') {
    click('core-add')
    await until(() => document.querySelector('[data-testid=core-add-dialog]'))
    await setupScenario()
  }
  if (dialog === 'core-repair') click('core-repair')
  // coremenu=<transport>: the menu of that core's row, open; coredetails=<transport>|all: the closed part, unfolded.
  const menuOf = q.get('coremenu')
  if (menuOf) await openRowMenu(document.querySelector<HTMLElement>(`[data-testid=core-row][data-transport=${menuOf}]`))
  const detailsOf = q.get('coredetails')
  for (const d of detailsOf ? document.querySelectorAll<HTMLDetailsElement>(`[data-testid=core-row]${detailsOf === 'all' ? '' : `[data-transport=${detailsOf}]`} [data-testid=core-row-details]`) : []) d.open = true
  if (dialog === 'core-forwarding') {
    await openRowMenu(document.querySelector<HTMLElement>('[data-testid=core-row][data-transport=ssh]'))
    pressInRowMenu(document.querySelector<HTMLElement>('[data-testid=core-row][data-transport=ssh]'), 'core-forwarding-entry')
    await until(() => document.querySelector('[data-testid=core-forwarding]'))
    if (q.get('relink') === '1') {
      document.querySelector<HTMLInputElement>('[data-testid=core-x11-choice][data-value=untrusted]')?.click()
      await nextTick()
      click('core-forwarding-save')
      await until(() => document.querySelector('[data-testid=core-row-relink]'))
    }
  }
  if (dialog === 'core-stop') {
    await openRowMenu(document.querySelector<HTMLElement>('[data-testid=core-row][data-transport=wss]'))
    pressInRowMenu(document.querySelector<HTMLElement>('[data-testid=core-row][data-transport=wss]'), 'core-stop-entry')
    await until(() => document.querySelector('[data-testid=core-stop]'))
    if (q.get('stop') === 'refused' || q.get('stop') === 'done') {
      await decide('core-stop-ok')
      await until(() => document.querySelector(q.get('stop') === 'done' ? '[data-testid=core-row-retry]' : '[data-testid=core-stop-problem]'))
    }
  }
  if (dialog === 'core-remove' || dialog === 'core-remove-force') {
    const removed = `[data-testid=core-row][data-transport=${q.get('removerow') ?? 'wss'}]`
    await openRowMenu(document.querySelector<HTMLElement>(removed))
    pressInRowMenu(document.querySelector<HTMLElement>(removed), 'core-remove-entry')
    await until(() => document.querySelector('[data-testid=core-remove]'))
    if (dialog === 'core-remove-force') {
      await decide('core-remove-ok')
      await until(() => document.querySelector('[data-testid=core-remove][data-phase=force]'))
      if (q.get('forced') === 'slow') await decide('core-remove-force-ok')
    }
  }
}

async function pairScenario(): Promise<void> {
  const keyAt = (at: string) => {
    if (at in VIEW_ENTRY) return openViewTab(at as ViewName).key
    const keys = stripTabs().map((x) => x.key).sort((a, b) => a - b)
    return at === 'last' ? keys[keys.length - 1] : keys[Number(at) - 1]
  }
  if (q.get('shells') === '1') {
    const folders = ['~/projects/demo-site', '~/projects/demo-infra', '/var/log', '~', '/etc/nginx', '~/projects/demo-api', '/srv/backup', '~/notes', '/etc/systemd']
    workspace.tabs.filter((x) => !x.agent && !x.view && !x.person).forEach((x, i) => x.session.term.write(`\x1b]0;fake-user@workstation: ${folders[i % folders.length]}\x07`))
    await new Promise((r) => setTimeout(r, 100))
  }
  for (const part of q.get('names')?.split('|') ?? []) nameTab(keyAt(part.slice(0, part.indexOf(':'))), part.slice(part.indexOf(':') + 1))
  const pair = q.get('pair')?.split(',').map(keyAt)
  if (pair) {
    if (q.get('layout') === 'rows') split.direction = 'rows'
    showBeside(pair[1], pair[0])
    split.share = Number(q.get('share') ?? 0.5)
    if (q.get('work') === 'second') activate(pair[1])
    if (q.get('then')) activate(keyAt(q.get('then')!))
    await new Promise((r) => setTimeout(r, 200))
    focusActiveTerminal()
    await new Promise((r) => setTimeout(r, 200))
  }
  if (q.get('naming')) naming.key = keyAt(q.get('naming')!)
  if (q.has('nametext')) {
    await nextTick()
    const field = document.querySelector<HTMLInputElement>('[data-testid=tab-name-field]')
    if (field) {
      field.value = q.get('nametext')!
      field.dispatchEvent(new Event('input', { bubbles: true }))
    }
  }
  if (q.get('copymenu') === '1') {
    const title = document.getElementById(`${q.get('view')}-title`)!
    getSelection()?.selectAllChildren(title)
    const box = title.getBoundingClientRect()
    title.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: box.left + 24, clientY: box.bottom - 6 }))
  }
  if (q.get('termmenu') === '1') {
    const own = workspace.tabs.find((x) => x.key === workspace.activeKey)!.session.term
    own.select(0, 1, 40)
    const box = own.element!.getBoundingClientRect()
    own.element!.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, button: 2, clientX: box.left + 180, clientY: box.top + 60 }))
  }
  // What the agents do behind the shown tab, and the terminals wrote something (team=, news=1).
  if (team.length || q.get('news') === '1') {
    const does = team.length ? team.map(([cli, state], i) => [`term-team-${cli}`, state, 4 + 17 * i] as const) : [['term-agent-1', 'done', 0] as const]
    for (const tab of workspace.tabs) if (tab.agent && team.length) tab.session.term.write(`\x1b]0;${F.TEAM[tab.agent].title}\x07`)
    for (const [terminal] of does) await activity(terminal, 'working', 30)
    await new Promise((r) => setTimeout(r, 1300))
    for (const [terminal, state, minutes] of does) await activity(terminal, state === 'held' ? 'working' : state, minutes)
    holds = [...holds, ...team.filter(([, state]) => state === 'held').map(([cli]) => ({ ...F.hold, id: `hold-team-${cli}`, conversation: `conv-team-${cli}`, asker: { kind: 'agent' as const, id: 'conv-tea', cli, terminal: `term-team-${cli}` } }))]
    if (holds.length) await emit('approvals', holds)
    if (q.get('news') === '1') for (const tab of workspace.tabs) if (tab.key !== workspace.activeKey && !tab.agent) tab.session.term.write('\r\nBackup finished: 12 files\r\n')
    await new Promise((r) => setTimeout(r, 400))
  }
  // The search in the terminal worked in, over a log long enough to have a history (findalt=1: a program on the whole screen).
  if (q.has('find')) {
    const tab = workspace.tabs.find((x) => x.key === workspace.activeKey)!
    const hosts = ['web-01', 'web-02', 'db-01']
    let log = q.get('findalt') === '1' ? '\x1b[?1049h\x1b[H' : '\r\n'
    for (let i = 0; i < (q.get('findalt') === '1' ? 14 : 170); i++) {
      const at = `2026-12-28 10:${String(Math.floor(i / 60)).padStart(2, '0')}:${String(i % 60).padStart(2, '0')}`
      log += i % (q.get('findalt') === '1' ? 4 : 10) === (q.get('findalt') === '1' ? 1 : 4) ? `${at} ${hosts[i % 3]} nginx[812]: \x1b[31merror\x1b[0m: upstream timed out (110) while reading /orders/${1000 + i}\r\n` : `${at} ${hosts[i % 3]} nginx[812]: GET /orders/${1000 + i} 200 ${12 + (i % 40)} ms\r\n`
    }
    await new Promise<void>((r) => tab.session.term.write(log + (q.get('findalt') === '1' ? '~\r\n"access.log" 14L' : 'fake-user@workstation:~$ '), r))
    searchTerminal()
    await nextTick()
    if (q.get('findcase') === '1') click('term-search-case')
    const field = document.querySelector<HTMLInputElement>('[data-testid=term-search-field]')!
    field.value = q.get('find')!
    field.dispatchEvent(new Event('input', { bubbles: true }))
    for (let i = 0; i < Number(q.get('findsteps') ?? 0); i++) click('term-search-earlier')
  }
  if (q.get('splitmenu') === '1') click('bar-split')
  if (q.get('tabmenu')) {
    const tab = document.getElementById(`tabbtn-${keyAt(q.get('tabmenu')!)}`)
    const box = tab?.getBoundingClientRect()
    tab?.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: (box?.left ?? 0) + 30, clientY: (box?.top ?? 0) + 18 }))
    await nextTick()
  }
}

async function scenario(): Promise<void> {
  if (screen === 'workspace') await workspaceScenario()
  else if (screen.startsWith('login')) await until(() => document.querySelector('[data-testid=login-screen]'))
  else await until(() => document.querySelector('main'))
  await modeScenario()
  if (screen === 'core-setup') await setupScenario()
  await coresScenario()
  if (dialog?.startsWith('rdp-entra') && (q.get('entrawin') || q.get('entrabusy'))) {
    await until(() => document.querySelector('[data-testid=rdp-prompt-entra]'))
    await new Promise((r) => setTimeout(r, 800))
    if (q.get('entrabusy')) await decide('rdp-prompt-entra')
    else await emit('rdp-entra', { core: askCore ?? shownCore() ?? 'local', id: rdpPrompts[0]?.id, state: q.get('entrawin'), ...(q.get('entrawin') === 'browser' ? { returns: entraReturns } : {}) })
    await new Promise((r) => setTimeout(r, 200))
  }
  if (screen === 'workspace') await kbMock.scenario()
  if (screen === 'workspace') await issuesMock.scenario()
  if (screen === 'workspace') await workspacesMock.scenario()
  if (screen === 'workspace') await consoleMock.scenario()
  // A dialog of the ways in is for the record shown, so a record is shown first.
  const access = q.get('targetsel') ? [targetsMock, accessMock] : [accessMock, targetsMock]
  if (screen === 'workspace') for (const mock of access) await mock.scenario()
  if (screen === 'workspace' && q.get('targetsel')) await kbMock.showFacts()
  // The update dialogs, from the status bar or from the screen of a failed link (updates-mock.ts).
  if (screen === 'workspace' || screen === 'core-failed') await updatesMock.scenario()
  if (screen === 'workspace' && tabWindowsMock.own !== 'main') await tabWindowsMock.scenario()
  if (screen === 'workspace') await pairScenario()
  if (screen === 'workspace' && tabWindowsMock.own === 'main') await tabWindowsMock.scenario()
  if (q.get('linknotice') === '1') {
    // The page subscribes while it starts (App.vue); the notice is sent once it listens, as the window would.
    await until(() => calls.some((c) => c.cmd === 'ssh_link_prompts_open'))
    await new Promise((r) => setTimeout(r, 50))
    void emit('ssh-link-notice', F.linkNotice)
    await until(() => document.querySelector('[data-testid=ssh-link-notice]'))
  }
  if (linkPrompts.length) await until(() => document.querySelector('[data-testid=ssh-link-prompt]'))
  ;(window as unknown as { __preview: unknown }).__preview = {
    ...tabWindowsMock.acts,
    /** An agent's command in the shown PowerShell that ends at once (powershell-mock.ts). */
    agentRuns: (command: string) => powershellMock.agentRuns(command),
    /** The RDP session of the shown tab ends; `another`: one of the same name is there afterwards. */
    endDesktop: async (another: boolean) => {
      const { name, kind } = shownDesktop
      const row = sessions.find((s) => s.name === name && s.kind === kind)!
      D.endSession(name, 'the user logged off', 'server_ended')
      sessions = sessions.filter((s) => s !== row)
      void emit('sessions', sessions)
      await new Promise((done) => setTimeout(done, 300))
      if (another) sessions = [...sessions, row]
      void emit('sessions', sessions)
    },
    anotherPowerShell: (n: number) => powershellMock.another(n),
    activity,
    calls,
    ready: true,
    hold: (n = 1) => {
      // An id is never used twice, as in the core.
      const id = `hold-demo-${++holdNumber}-${calls.length}`
      holds = [{ ...F.hold, id }, ...(n > 1 ? [{ ...F.hold2, id: `${id}-b` }] : [])]
      void emit('approvals', holds, askCore ?? undefined)
    },
    /** The core sends its sessions as `change` makes them of the ones there are. */
    setSessions: (change: (rows: SessionRow[]) => SessionRow[]) => {
      sessions = change(sessions)
      void emit('sessions', sessions)
    },
    /** An agent links a context of kubectl while the window shows it as free. */
    linkElsewhere: (context: string) => {
      targetsMock.linkedElsewhere(context)
      void emit('kb_changed', {})
    },
    /** The computer of an installation sends `n` long lines and as many steps that its plan does not have; the time the
     *  page needed for them, in milliseconds. */
    installFlood: async (n: number) => {
      const plan = String((calls.find((c) => c.cmd === 'core_install_run')?.args as { plan?: string } | undefined)?.plan ?? '')
      const began = performance.now()
      for (let i = 0; i < n; i++) {
        void emit('core-install-output', { plan, step: 1, line: `line ${i} ${'x'.repeat(200)}` })
        void emit('core-install-step', { plan, step: 1000 + i, state: 'running', rc: null })
        if (i % 20 === 19) await new Promise((r) => setTimeout(r, 0))
      }
      return performance.now() - began
    },
    /** Five commands of one agent are held, and it ends. */
    endsMany,
    endHoldUnseen,
    /** The oldest hold ends without a decision here: nobody answered, its agent ended, another window decided, ... */
    endHold: (state: EndedHoldView['state'] = 'timed_out', reason: EndedHoldView['reason'] = 'no_answer') => endHold(holds[0]?.id, state, reason),
    /** The agent's call of the hold `id` is held again: the core sends the new question, then the end of the old one. */
    holdAgain: async (id: string) => {
      const old = holds.find((h) => h.id === id)!
      holds = [...holds, { ...old, id: `hold-demo-${++holdNumber}-${calls.length}` }]
      void emit('approvals', holds, askCore ?? undefined)
      await new Promise((r) => setTimeout(r, 60))
      endHold(old.id, 'cancelled', 'replaced')
    },
    /** The same, and the page does not know yet: the next decision on the old one comes too late. */
    replaceUnseen: (id: string) => {
      const old = holds.find((h) => h.id === id)!
      endedHolds = [{ id: old.id, command: old.command, menu: old.menu, origin: old.origin, conversation: old.conversation, asker: old.asker, state: 'cancelled', reason: 'replaced', ended_ms: Date.now() }, ...endedHolds]
      holds = holds.map((h) => (h === old ? { ...old, id: `hold-demo-${++holdNumber}-${calls.length}` } : h))
    },
    /** The audit log of the running tools: cannot be written (a key of F.auditFailures), or can again (null). */
    auditLog: (code: string | null) => {
      auditLog = code
      void emit('tools-status', toolsStatus())
    },
    ask: (kind: string, again = 0, asker: string | null = null) => {
      askAgain = again
      prompts = placed(F.prompts(kind), asker)
      void emit('ssh-prompts', prompts, askCore ?? undefined)
    },
    /** ssh asks while the window links the SSH core (a key of F.linkQuestions); each call is a new question. */
    askLink: (kind: string) => {
      const question = { ...F.linkQuestions[kind], id: F.linkQuestions[kind].id + calls.length * 100 }
      linkPrompts = [...linkPrompts, question]
      void emit('ssh-link-prompt', question)
    },
    /** The CLI of every agent in a tab prints this. */
    agentPrints: (text: string) => {
      for (const x of workspace.tabs) if (x.agent) x.session.term.write(text)
    },
    /** The person's attempt to connect ends by itself while it asks. */
    endAttemptNow: () => accessMock.endAttemptNow(),
    loginNow: (how: 'typed' | 'menu') => accessMock.loginNow(how),
    /** ssh stopped asking: every open question of the link is withdrawn. */
    withdrawLink: () => {
      for (const x of linkPrompts) void emit('ssh-link-prompt-withdrawn', { id: x.id })
      linkPrompts = []
    },
    /** ssh says a security key waits for a touch. */
    linkNotice: () => void emit('ssh-link-notice', F.linkNotice),
    /** An RDP connection asks (`unknown`, `changed`, `password`). */
    askRdp: (kind: string) => {
      rdpPrompts = [{ ...F.rdpQuestions[kind], id: F.rdpQuestions[kind].id + calls.length * 100 }]
      void emit('rdp-prompts', { questions: rdpPrompts }, askCore ?? undefined)
    },
    /** The core changes the content of the question that is open: the same question, other facts. */
    changeRdp: (facts: Partial<(typeof rdpPrompts)[number]>) => {
      rdpPrompts = rdpPrompts.map((p) => ({ ...p, ...facts }))
      void emit('rdp-prompts', { questions: rdpPrompts }, askCore ?? undefined)
    },
    /** A VNC connection asks for its password (`password`, `via`, `apple`). */
    askVnc: (kind: string) => {
      vncPrompts = [{ ...F.vncQuestions[kind], id: F.vncQuestions[kind].id + calls.length * 100 }]
      void emit('vnc-prompts', { questions: vncPrompts }, askCore ?? undefined)
    },
    /** A device asks for its password in an agent's console (`telnet`, `serial`, `long`). */
    askConsole: consoleMock.ask,
    endConsole: consoleMock.end,
    plug: consoleMock.plug,
    withdrawVnc: () => {
      vncPrompts = []
      void emit('vnc-prompts', { questions: vncPrompts }, askCore ?? undefined)
    },
    /** The connection attempt ended: its question leaves the queue. */
    /** Microsoft's window of the question opens, has answered or closes. */
    entra: (state: string, returns?: 'itself' | 'paste', id = rdpPrompts[0]?.id) => emit('rdp-entra', { core: askCore ?? shownCore() ?? 'local', id, state, ...(returns ? { returns } : {}) }),
    withdrawRdp: () => {
      rdpPrompts = []
      void emit('rdp-prompts', { questions: rdpPrompts }, askCore ?? undefined)
    },
    /** One more question of ssh, beside the ones there are. */
    /** What the terminal shown sends on, for one check: `into` gets it. */
    listen: (into: string[]) => void workspace.tabs.find((x) => x.key === workspace.activeKey)?.session.term.onData((d) => into.push(d)),
    /** What the terminal shown prints. */
    print: (text: string) => workspace.tabs.find((x) => x.key === workspace.activeKey)?.session.term.write(text),
    askAlso: (kind: string, asker: string | null = null) => {
      const more = placed(F.prompts(kind), asker).questions.map((x) => ({ ...x, id: x.id + 1000 + calls.length * 100 }))
      prompts = { ...prompts, questions: [...prompts.questions, ...more] }
      void emit('ssh-prompts', prompts, askCore ?? undefined)
    },
    /** A web session asks (a key of F.webQuestions); each call is a new question. */
    askWeb: (kind: string) => {
      webPrompts = [{ ...F.webQuestions[kind], id: F.webQuestions[kind].id + calls.length * 100 }]
      void emit('web-prompts', { questions: webPrompts }, askCore ?? undefined)
    },
    withdrawWeb: () => {
      webPrompts = []
      void emit('web-prompts', { questions: webPrompts }, askCore ?? undefined)
    },
    /** What the desktop view sent, as counts by kind. */
    desktopInput: D.inputSeen,
    desktopPointer: D.pointerSeen,
    /** The application withdraws the pending question (ssh ended). */
    withdraw: () => {
      prompts = { questions: [], notices: [] }
      void emit('ssh-prompts', prompts, askCore ?? undefined)
    },
    /** The synchronisation reports a state (in the standalone mode the page must show nothing of it). */
    sync: (name: SyncView['state']) => void emit('sync', F.sync(name)),
    /** The program of the Claude Code tab ends by itself (`clean`, `failed`, `signal`, `lost`, `gone`). */
    endAgent,
  }
}

trackInputModality()
trackTyping()
dropBrowserDefaults()

setupI18n().then(async (i18n) => {
  if (displayWindow) {
    // The page of a separate window of a display session, as main.ts mounts it for a window labelled `display-<n>`.
    // Its core is the active one of the list (cores=windows: the Windows computer linked over WSS).
    if (coresList.active) setShownCore(coresList.active)
    createApp(DisplayWindow).use(i18n).directive('tip', vTip).mount('#app')
    await until(() => document.querySelector(displayAway ? `[data-testid=display-view][data-state=${displayAway}]` : '.desktop-canvas'))
    if (!displayAway) await new Promise((r) => setTimeout(r, 400))
    else if (displayState === 'disconnected') await winScenario()
    if (displayState === 'ended') {
      D.endSession(F.DISPLAY_AGENT, 'the display session ended with its conversation', 'ended')
      displays = displays.filter((v) => v.name !== F.DISPLAY_AGENT)
      void emit('display_sessions', displays)
      await until(() => document.querySelector('[data-testid=display-view][data-state=ended]'))
    }
    ;(window as unknown as { __preview: unknown }).__preview = { calls, ready: true, desktopInput: {} }
    return
  }
  createApp(App).use(i18n).directive('tip', vTip).mount('#app')
  void scenario()
})
