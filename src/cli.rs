use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use chrono::Local;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};

use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap},
};

use crate::crypto::Key;
use crate::env_import;
use crate::models::Credential;
use crate::notion::{
    NewCredential, WipeNotionOutcome, archive_credential, create_credential, update_credential,
    update_credential_reference,
};
use crate::rotation::{self, RotationAlert};
use crate::secrets::{CLIPBOARD_CLEAR_SECONDS, CopyOutcome, Database, SecretItem};
use zeroize::Zeroize;

const MENU_ITEMS: [&str; 15] = [
    "Add Credential",
    "Import .env File",
    "Search / Retrieve Credential",
    "List Credentials",
    "Update Credential",
    "Register Existing Credential",
    "Rotate Credential",
    "Rotate Master Key",
    "Restore from Backup",
    "Wipe All Secrets",
    "Wipe Notion Credentials",
    "Store Notion API Key",
    "Delete Notion API Key",
    "Delete Credential",
    "Exit",
];

const ADD_CHOICES: [&str; 2] = ["Create a new credential", "Use an existing credential"];

const ADD_FIELDS: [&str; 9] = [
    "Name",
    "Purpose",
    "Environment Variable",
    "Environment",
    "Repository",
    "Owner",
    "Rotation Frequency",
    "Last Rotated",
    "Next Rotation Due",
];

const REQUIRED_ADD_FIELDS: usize = 1;

const IMPORT_FIELDS: [&str; 5] = [
    "Path to .env",
    "Environment",
    "Owner",
    "Repository",
    "Rotation Frequency",
];

const UPDATE_FIELDS: [&str; 10] = [
    "Name",
    "Purpose",
    "Credential Reference",
    "Environment Variable",
    "Environment",
    "Repository",
    "Owner",
    "Rotation Frequency",
    "Last Rotated",
    "Next Rotation Due",
];

const REQUIRED_UPDATE_FIELDS: [usize; 2] = [0, 2];

const BG: Color = Color::Rgb(11, 18, 32);
const PANEL_BG: Color = Color::Rgb(5, 8, 15);
const BORDER: Color = Color::Rgb(34, 48, 74);
const TEXT: Color = Color::Rgb(230, 237, 247);
const MUTED: Color = Color::Rgb(147, 164, 189);
const ACCENT: Color = Color::Rgb(126, 226, 168);
const AMBER: Color = Color::Rgb(240, 198, 116);
const DANGER: Color = Color::Rgb(255, 105, 105);
const BADGE_ACTIVE_BG: Color = Color::Rgb(18, 40, 28);
const BADGE_INACTIVE_BG: Color = Color::Rgb(46, 36, 18);
const BADGE_REVOKED_BG: Color = Color::Rgb(48, 20, 20);
const SELECT_BG: Color = Color::Rgb(27, 42, 68);
const SPLASH_COLORS: [Color; 4] = [
    ACCENT,
    Color::Rgb(112, 199, 255),
    Color::Rgb(196, 149, 255),
    AMBER,
];
const SPLASH_DURATION: Duration = Duration::from_millis(1500);
const SPLASH_FRAME: Duration = Duration::from_millis(45);
const ROTATION_NOTICE_META: &str = "rotation-notified";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Menu,
    Add,
    AddDetails,
    AddSecret,
    AddExisting,
    AddResult,
    ImportEnv,
    ImportResult,
    Search,
    List,
    Details,
    Update,
    UpdateDetails,
    UpdateSecret,
    Register,
    Rotate,
    RotateSecret,
    RotateMasterKey,
    RestoreBackup,
    WipeSecrets,
    WipeNotion,
    SetNotionApiKey,
    DeleteNotionApiKey,
    DeleteCredential,
}

impl Screen {
    fn title(self) -> &'static str {
        match self {
            Screen::Menu => "CREDENTIAL OPERATIONS",
            Screen::Add => "ADD CREDENTIAL",
            Screen::AddDetails => "ADD CREDENTIAL · METADATA",
            Screen::AddSecret => "ADD CREDENTIAL · SECRET",
            Screen::AddExisting => "SELECT CREDENTIAL",
            Screen::AddResult => "ADD CREDENTIAL · RESULT",
            Screen::ImportEnv => "IMPORT .ENV FILE",
            Screen::ImportResult => "IMPORT .ENV · RESULT",
            Screen::Search => "SEARCH / RETRIEVE",
            Screen::List => "CREDENTIALS",
            Screen::Details => "CREDENTIAL DETAILS",
            Screen::Update => "UPDATE CREDENTIAL",
            Screen::UpdateDetails => "UPDATE CREDENTIAL · METADATA",
            Screen::UpdateSecret => "UPDATE CREDENTIAL · SECRET",
            Screen::Register => "REGISTER CREDENTIAL",
            Screen::Rotate => "ROTATE CREDENTIAL",
            Screen::RotateSecret => "ROTATE CREDENTIAL · NEW SECRET",
            Screen::RotateMasterKey => "ROTATE MASTER KEY",
            Screen::RestoreBackup => "RESTORE FROM BACKUP",
            Screen::WipeSecrets => "WIPE ALL SECRETS",
            Screen::WipeNotion => "WIPE NOTION CREDENTIALS",
            Screen::SetNotionApiKey => "STORE NOTION API KEY",
            Screen::DeleteNotionApiKey => "DELETE NOTION API KEY",
            Screen::DeleteCredential => "DELETE CREDENTIAL",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Screen::Menu => "Use ↑ / ↓ to navigate · Enter to open · q to quit",
            Screen::Add => "↑ / ↓ to choose · Enter to continue · Esc to go back",
            Screen::AddDetails => {
                "Type to edit · Tab / ↑ / ↓ switches fields · Enter to continue · Esc to go back"
            }
            Screen::AddSecret => {
                "Type the API secret (hidden) · Enter creates the item · Esc discards and goes back"
            }
            Screen::AddExisting => "↑ / ↓ Navigate · Enter select · Esc Back",
            Screen::AddResult => "Esc Back to menu",
            Screen::ImportEnv => {
                "Type to edit · Tab / ↑ / ↓ switches fields · Enter starts the import · Esc to go back"
            }
            Screen::ImportResult => "Esc Back to menu",
            Screen::Search => "Type to filter · ↑ / ↓ select · Enter view details · Esc to go back",
            Screen::List => "↑ / ↓ Navigate · Enter View details · r Refresh · Esc Back",
            Screen::Details => "↑ / ↓ Scroll · c Copy secret · Esc Back · q Menu",
            Screen::Update => "↑ / ↓ Navigate · Enter edit · Esc Back",
            Screen::UpdateDetails => {
                "Type to edit · Tab / ↑ / ↓ switches fields · Enter to continue · Esc to go back"
            }
            Screen::UpdateSecret => {
                "Type a new secret (hidden) · Enter saves · leave empty to keep the current secret · Esc back"
            }
            Screen::Register => {
                "Type to edit · Tab / ↑ / ↓ switches fields · Enter to save · Esc to go back"
            }
            Screen::Rotate => "↑ / ↓ to choose · Enter to rotate · Esc to go back",
            Screen::RotateSecret => {
                "Type the new API secret (hidden) · Enter rotates · Esc to go back"
            }
            Screen::RotateMasterKey => {
                "Type ROTATE to confirm · Enter rotates the key · Esc to go back"
            }
            Screen::RestoreBackup => {
                "Enter the path to a backup database · Enter restores · Esc to go back"
            }
            Screen::WipeSecrets => {
                "Type WIPE to delete every local secret · Enter confirms · Esc to go back"
            }
            Screen::WipeNotion => {
                "Type WIPE to archive every Notion entry · Enter confirms · Esc to go back"
            }
            Screen::SetNotionApiKey => "Type to edit · Enter to save · Esc to go back",
            Screen::DeleteNotionApiKey => {
                "Type DELETE to confirm · Enter to delete · Esc to go back"
            }
            Screen::DeleteCredential => "↑ / ↓ Navigate · Enter delete · Esc to go back",
        }
    }

    fn is_form(self) -> bool {
        matches!(
            self,
            Screen::AddDetails
                | Screen::ImportEnv
                | Screen::Search
                | Screen::UpdateDetails
                | Screen::Register
                | Screen::RotateMasterKey
                | Screen::RestoreBackup
                | Screen::WipeSecrets
                | Screen::WipeNotion
                | Screen::SetNotionApiKey
                | Screen::DeleteNotionApiKey
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingAction {
    CopySecret,
    LoadItems,
    CreateItem,
    RegisterExisting {
        item_id: String,
        item_title: String,
    },
    UpdateCredential {
        page_id: String,
        metadata: NewCredential,
        original_name: String,
        original_reference: Option<String>,
        new_secret: Option<String>,
    },
    RotateCredential {
        page_id: Option<String>,
        metadata: NewCredential,
        original_name: String,
        reference: Option<String>,
        next_due: Option<String>,
        new_secret: String,
    },
}

enum LoadRequest {
    Startup,
    Screen(Screen),
    Refresh {
        name: Option<String>,
        index: Option<usize>,
        status: String,
    },
}

struct PendingLoad {
    receiver: Receiver<Result<Vec<Credential>, String>>,
    request: LoadRequest,
}

struct PendingImport {
    receiver: Receiver<Result<ImportOutcome, String>>,
    path: String,
}

/// Handle to a running Notion wipe: the worker archives pages and reports the
/// counts back through this channel.
struct PendingWipeNotion {
    receiver: Receiver<Result<WipeNotionOutcome, String>>,
}

#[derive(Default)]
struct ImportOutcome {
    imported: Vec<String>,
    repaired: Vec<String>,
    skipped: Vec<String>,
    failed: Vec<String>,
}

/// Colour weight of a single banner segment, so each part of the status line
/// can stand out on its own (red for a problem, green for OK, muted for the
/// separators) instead of the whole line sharing one colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentTone {
    /// A healthy value: secrets present, token set, key loaded.
    Good,
    /// A problem that stops the user: zero secrets, missing token/key.
    Bad,
    /// Secondary text such as the `·` separators.
    Muted,
}

/// One piece of the status line: the text and how loudly to colour it.
#[derive(Debug, Clone)]
struct BannerSegment {
    text: String,
    tone: SegmentTone,
}

/// Startup summary of the local store, derived from [`StoreHealth`]. It calls
/// out an empty store, which is the root cause behind most "no secret found"
/// reports, without echoing the full database path.
struct StoreBanner {
    segments: Vec<BannerSegment>,
}

struct ImportDefaults {
    environment: String,
    owner: String,
    repository: String,
    rotation_frequency: String,
    last_rotated: Option<String>,
    next_rotation_due: Option<String>,
}

struct Form {
    fields: Vec<(&'static str, String)>,
    active: usize,
}

impl Form {
    fn new(labels: &[&'static str]) -> Self {
        Self {
            fields: labels.iter().map(|label| (*label, String::new())).collect(),
            active: 0,
        }
    }

    fn value(&self, index: usize) -> &str {
        self.fields
            .get(index)
            .map(|(_, value)| value.as_str())
            .unwrap_or("")
    }

    fn next(&mut self) {
        if !self.fields.is_empty() {
            self.active = (self.active + 1) % self.fields.len();
        }
    }

    fn previous(&mut self) {
        if !self.fields.is_empty() {
            self.active = (self.active + self.fields.len() - 1) % self.fields.len();
        }
    }

    fn push(&mut self, character: char) {
        if let Some((_, value)) = self.fields.get_mut(self.active) {
            value.push(character);
        }
    }

    fn backspace(&mut self) {
        if let Some((_, value)) = self.fields.get_mut(self.active) {
            value.pop();
        }
    }
}

struct Dashboard {
    screen: Screen,
    selected: usize,
    status: String,
    form: Form,
    credentials: Vec<Credential>,
    selected_credential: usize,
    search_selected: usize,
    details_offset: usize,
    details_origin: Screen,
    pending_action: Option<PendingAction>,
    add_choice: usize,
    secret_input: String,
    items: Vec<SecretItem>,
    item_selected: usize,
    result_lines: Vec<String>,
    pending_load: Option<PendingLoad>,
    pending_import: Option<PendingImport>,
    pending_wipe_notion: Option<PendingWipeNotion>,
    notify_rotation: bool,
    database: Database,
}

impl Dashboard {
    fn new(database: Database) -> Self {
        Self {
            screen: Screen::Menu,
            selected: 0,
            status: Screen::Menu.hint().to_string(),
            form: Form::new(&[]),
            credentials: Vec::new(),
            selected_credential: 0,
            search_selected: 0,
            details_offset: 0,
            details_origin: Screen::List,
            pending_action: None,
            add_choice: 0,
            secret_input: String::new(),
            items: Vec::new(),
            item_selected: 0,
            result_lines: Vec::new(),
            pending_load: None,
            pending_import: None,
            pending_wipe_notion: None,
            notify_rotation: false,
            database,
        }
    }
    /// Builds the store-health banner, or `None` when nothing needs flagging.
    /// A healthy store (secrets present, Notion token set, master key loaded)
    /// returns `None`, so the UI shows no banner at all and only warns when a
    /// problem would break copying.
    fn store_banner(&self) -> Option<StoreBanner> {
        let health = self.database.store_health();

        let problems = health.secret_count == 0 || !health.has_notion_key || !health.encrypted;
        if !problems {
            return None;
        }

        let separator = || BannerSegment {
            text: " · ".to_string(),
            tone: SegmentTone::Muted,
        };

        // Zero secrets and a missing token/key are hard problems, so they go
        // red; healthy values go green. That makes an unusable store jump out
        // instead of blending into one amber line.
        let secret_tone = if health.secret_count == 0 {
            SegmentTone::Bad
        } else {
            SegmentTone::Good
        };
        let notion_tone = if health.has_notion_key {
            SegmentTone::Good
        } else {
            SegmentTone::Bad
        };
        let key_tone = if health.encrypted {
            SegmentTone::Good
        } else {
            SegmentTone::Bad
        };

        let mut segments = vec![
            BannerSegment {
                text: format!(
                    "{} secret{}",
                    health.secret_count,
                    if health.secret_count == 1 { "" } else { "s" }
                ),
                tone: secret_tone,
            },
            separator(),
            BannerSegment {
                text: format!(
                    "notion {}",
                    if health.has_notion_key {
                        "ok"
                    } else {
                        "missing"
                    }
                ),
                tone: notion_tone,
            },
            separator(),
            BannerSegment {
                text: format!("master {}", if health.encrypted { "ok" } else { "none" }),
                tone: key_tone,
            },
        ];

        // Add the actionable hint for whichever problem is present.
        if health.secret_count == 0 {
            segments.push(separator());
            segments.push(BannerSegment {
                text: "EMPTY — copy will fail".to_string(),
                tone: SegmentTone::Bad,
            });
        } else if !health.has_notion_key {
            segments.push(separator());
            segments.push(BannerSegment {
                text: "set a Notion key".to_string(),
                tone: SegmentTone::Bad,
            });
        } else {
            segments.push(separator());
            segments.push(BannerSegment {
                text: "start the app normally to load the master key".to_string(),
                tone: SegmentTone::Bad,
            });
        }

        Some(StoreBanner { segments })
    }

    fn start_load(&mut self, request: LoadRequest) {
        let path = self.database.path().to_path_buf();
        let key = self.database.key();
        let (sender, receiver) = mpsc::channel();

        std::thread::spawn(move || {
            let result = Database::open_with_optional_key(&path, key)
                .and_then(|database| crate::notion::list_credentials(&database))
                .map_err(|error| format!("{error:#}"));
            let _ = sender.send(result);
        });

        self.pending_load = Some(PendingLoad { receiver, request });
        self.status = "Loading credentials from Notion…".to_string();
    }

    fn poll_background(&mut self) {
        self.poll_load();
        self.poll_import();
        self.poll_wipe_notion();
    }

    fn poll_load(&mut self) {
        let Some(pending) = self.pending_load.take() else {
            return;
        };

        match pending.receiver.try_recv() {
            Ok(Ok(credentials)) => self.apply_loaded(pending.request, credentials),
            Ok(Err(error)) => {
                self.status = format!("Failed to load credentials: {error}");
            }
            Err(TryRecvError::Empty) => {
                self.pending_load = Some(pending);
            }
            Err(TryRecvError::Disconnected) => {
                self.status = "Credential loading stopped unexpectedly.".to_string();
            }
        }
    }

    fn has_pending_work(&self) -> bool {
        self.pending_load.is_some()
            || self.pending_import.is_some()
            || self.pending_wipe_notion.is_some()
    }

    fn poll_import(&mut self) {
        let Some(pending) = self.pending_import.take() else {
            return;
        };

        match pending.receiver.try_recv() {
            Ok(result) => self.apply_import(pending.path, result),
            Err(TryRecvError::Empty) => {
                self.pending_import = Some(pending);
            }
            Err(TryRecvError::Disconnected) => {
                self.status = "Import stopped unexpectedly.".to_string();
            }
        }
    }

    fn apply_import(&mut self, path: String, result: std::result::Result<ImportOutcome, String>) {
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(error) => {
                self.status = format!("Import failed: {error}");
                return;
            }
        };

        let mut lines = vec![format!(
            "Imported {} of {} credentials from {path}.",
            outcome.imported.len(),
            outcome.imported.len()
                + outcome.repaired.len()
                + outcome.skipped.len()
                + outcome.failed.len()
        )];

        if !outcome.repaired.is_empty() {
            lines.push(format!("Repaired {}", outcome.repaired.len()));
        }
        if !outcome.skipped.is_empty() {
            lines.push(format!("Skipped {}", outcome.skipped.len()));
        }
        if !outcome.failed.is_empty() {
            lines.push(format!("Failed {}", outcome.failed.len()));
        }

        if !outcome.imported.is_empty() {
            lines.push(String::new());
            lines.push("Imported".to_string());
            for name in outcome.imported.iter().take(20) {
                lines.push(format!("  {name}"));
            }
            if outcome.imported.len() > 20 {
                lines.push(format!("  … and {} more", outcome.imported.len() - 20));
            }
        }

        if !outcome.repaired.is_empty() {
            lines.push(String::new());
            lines.push("Repaired".to_string());
            for entry in outcome.repaired.iter().take(20) {
                lines.push(format!("  {entry}"));
            }
            if outcome.repaired.len() > 20 {
                lines.push(format!("  … and {} more", outcome.repaired.len() - 20));
            }
        }

        for (heading, entries) in [("Skipped", &outcome.skipped), ("Failed", &outcome.failed)] {
            if entries.is_empty() {
                continue;
            }
            lines.push(String::new());
            lines.push(heading.to_string());
            lines.extend(entries.iter().map(|entry| format!("  {entry}")));
        }

        self.result_lines = lines;
        self.screen = Screen::ImportResult;
        self.status = Screen::ImportResult.hint().to_string();

        self.start_load(LoadRequest::Refresh {
            name: None,
            index: None,
            status: format!(
                "Imported {} credentials from {path}.",
                outcome.imported.len()
            ),
        });
    }

    fn start_import(&mut self, path: String, defaults: ImportDefaults) {
        let db_path = self.database.path().to_path_buf();
        let key = self.database.key();
        let env_path = expand_tilde(&path);
        let display_path = path.clone();
        let thread_path = display_path.clone();
        let (sender, receiver) = mpsc::channel();

        std::thread::spawn(move || {
            let result = run_import(&db_path, key, &env_path, &thread_path, &defaults)
                .map_err(|error| format!("{error:#}"));
            let _ = sender.send(result);
        });

        self.pending_import = Some(PendingImport {
            receiver,
            path: display_path,
        });
        self.status = format!("Importing credentials from {path}…");
    }

    /// Archives every Notion credential page on a worker thread so the TUI
    /// stays responsive while the API calls run one page at a time.
    fn start_wipe_notion(&mut self) {
        let db_path = self.database.path().to_path_buf();
        let key = self.database.key();
        let (sender, receiver) = mpsc::channel();

        std::thread::spawn(move || {
            let result = Database::open_with_optional_key(&db_path, key)
                .and_then(|database| crate::notion::archive_all_credentials(&database))
                .map_err(|error| format!("{error:#}"));
            let _ = sender.send(result);
        });

        self.pending_wipe_notion = Some(PendingWipeNotion { receiver });
        self.status = "Archiving Notion credentials…".to_string();
    }

    fn poll_wipe_notion(&mut self) {
        let Some(pending) = self.pending_wipe_notion.take() else {
            return;
        };

        match pending.receiver.try_recv() {
            Ok(result) => self.apply_wipe_notion(result),
            Err(TryRecvError::Empty) => {
                self.pending_wipe_notion = Some(pending);
            }
            Err(TryRecvError::Disconnected) => {
                self.status = "Notion wipe stopped unexpectedly.".to_string();
            }
        }
    }

    fn apply_wipe_notion(&mut self, result: std::result::Result<WipeNotionOutcome, String>) {
        match result {
            Ok(outcome) => {
                self.credentials.clear();
                self.selected_credential = 0;
                self.search_selected = 0;

                let mut status = format!(
                    "Archived {} Notion credential{}.",
                    outcome.archived,
                    if outcome.archived == 1 { "" } else { "s" }
                );
                if !outcome.failed.is_empty() {
                    status.push_str(&format!(" {} could not be archived.", outcome.failed.len()));
                }
                self.status = status;
            }
            Err(error) => {
                self.status = format!("Notion wipe failed: {error}");
            }
        }
        self.back_to_menu();
    }

    fn apply_loaded(&mut self, request: LoadRequest, credentials: Vec<Credential>) {
        self.credentials = credentials;
        self.selected_credential = 0;
        self.search_selected = 0;

        match request {
            LoadRequest::Startup => {}
            LoadRequest::Screen(screen) => {
                if self.screen == screen {
                    self.finish_screen_load(screen);
                }
            }
            LoadRequest::Refresh {
                name,
                index,
                status,
            } => {
                if let Some(name) = name
                    && let Some(position) = self
                        .credentials
                        .iter()
                        .position(|credential| credential.name == name)
                {
                    self.selected_credential = position;
                }
                if let Some(index) = index {
                    self.selected_credential = index.min(self.credentials.len().saturating_sub(1));
                }
                self.status = if status.is_empty() {
                    self.loaded_status()
                } else {
                    status
                };
            }
        }

        self.notify_rotation_due();
    }

    fn finish_screen_load(&mut self, screen: Screen) {
        match screen {
            Screen::List => self.status = self.loaded_status(),
            Screen::Search => self.status = Screen::Search.hint().to_string(),
            Screen::Rotate | Screen::Update | Screen::DeleteCredential => {
                self.status = if self.credentials.is_empty() {
                    match screen {
                        Screen::Rotate => "No credentials available to rotate.",
                        Screen::Update => "No credentials available to update.",
                        _ => "No credentials available to delete.",
                    }
                    .to_string()
                } else {
                    screen.hint().to_string()
                };
            }
            _ => {}
        }
    }

    fn loaded_status(&self) -> String {
        format!(
            "Successfully loaded {} credentials from Notion.",
            self.credentials.len()
        )
    }

    fn rotation_alerts(&self) -> Vec<RotationAlert> {
        rotation::due_alerts(&self.credentials, Local::now().date_naive())
    }

    fn notify_rotation_due(&mut self) {
        if !self.notify_rotation {
            return;
        }

        let alerts = self.rotation_alerts();
        if alerts.is_empty() {
            return;
        }

        let today = Local::now().date_naive();
        let fingerprint = rotation::notification_fingerprint(&alerts, today);
        match self.database.get_meta(ROTATION_NOTICE_META) {
            Ok(Some(marker)) if marker == fingerprint => return,
            Ok(_) => {}
            Err(_) => return,
        }

        let body = applescript_escape(&rotation::notification_body(&alerts));
        let script = format!(
            "display notification \"{body}\" with title \"QuantumData\" subtitle \"Credential rotation\""
        );

        // Wait for osascript so the child is reaped, and only record the
        // fingerprint when the notification was actually delivered.
        if Command::new("osascript")
            .arg("-e")
            .arg(script)
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
        {
            let _ = self.database.set_meta(ROTATION_NOTICE_META, &fingerprint);
        }
    }

    fn open(&mut self, screen: Screen) {
        self.screen = screen;
        self.status = screen.hint().to_string();
        self.form = match screen {
            Screen::Add => {
                self.add_choice = 0;
                self.secret_input.zeroize();
                self.items.clear();
                self.item_selected = 0;
                Form::new(&[])
            }
            Screen::AddDetails => Form::new(&ADD_FIELDS),
            Screen::ImportEnv => {
                self.result_lines.clear();
                let mut form = Form::new(&IMPORT_FIELDS);
                form.fields[1].1 = "Local".to_string();
                form
            }
            Screen::Search => Form::new(&["Query"]),
            Screen::Update => {
                self.secret_input.zeroize();
                Form::new(&[])
            }
            Screen::UpdateDetails => Form::new(&UPDATE_FIELDS),
            Screen::UpdateSecret => Form::new(&[]),
            Screen::Register => Form::new(&["Existing credential", "Notion name"]),
            Screen::RotateMasterKey => Form::new(&["Type ROTATE to confirm"]),
            Screen::RestoreBackup => Form::new(&["Path to backup database"]),
            Screen::WipeSecrets => Form::new(&["Type WIPE to confirm"]),
            Screen::WipeNotion => Form::new(&["Type WIPE to confirm"]),
            Screen::SetNotionApiKey => Form::new(&["Notion API Key"]),
            Screen::DeleteNotionApiKey => Form::new(&["Type DELETE to confirm"]),
            _ => Form::new(&[]),
        };

        if screen == Screen::Search {
            self.search_selected = 0;
        }

        if matches!(
            screen,
            Screen::List
                | Screen::Search
                | Screen::Update
                | Screen::Rotate
                | Screen::DeleteCredential
        ) {
            self.start_load(LoadRequest::Screen(screen));
        }
    }

    fn back_to_menu(&mut self) {
        self.screen = Screen::Menu;
        self.form = Form::new(&[]);
        self.secret_input.zeroize();
        self.items.clear();
        self.result_lines.clear();
    }

    fn search_indices(&self) -> Vec<usize> {
        let query = self.form.value(0).trim().to_lowercase();
        self.credentials
            .iter()
            .enumerate()
            .filter(|(_, credential)| credential_matches(credential, &query))
            .map(|(index, _)| index)
            .collect()
    }

    fn search_matches(&self) -> Vec<&Credential> {
        self.search_indices()
            .into_iter()
            .filter_map(|index| self.credentials.get(index))
            .collect()
    }

    fn select_search_result(&mut self, delta: isize) {
        let indices = self.search_indices();
        if indices.is_empty() {
            return;
        }
        let last = indices.len() - 1;
        let next = (self.search_selected as isize + delta).clamp(0, last as isize) as usize;
        self.search_selected = next;
        let index = indices[next];
        self.status = format!("Selected: {}", self.credentials[index].name);
    }

    fn select_credential(&mut self, delta: isize) {
        if self.credentials.is_empty() {
            return;
        }
        let last = self.credentials.len() - 1;
        let next = (self.selected_credential as isize + delta).clamp(0, last as isize) as usize;
        self.selected_credential = next;
        self.status = format!("Selected: {}", self.credentials[next].name);
    }

    fn take_pending_action(&mut self) -> Option<PendingAction> {
        self.pending_action.take()
    }

    fn perform_action(&mut self, action: PendingAction) {
        match action {
            PendingAction::CopySecret => self.copy_selected_secret(),
            PendingAction::LoadItems => self.load_items(),
            PendingAction::CreateItem => self.create_new_credential(),
            PendingAction::RegisterExisting {
                item_id,
                item_title,
            } => self.register_existing(&item_id, &item_title),
            PendingAction::UpdateCredential {
                page_id,
                metadata,
                original_name,
                original_reference,
                new_secret,
            } => self.apply_update(
                page_id,
                metadata,
                original_name,
                original_reference,
                new_secret,
            ),
            PendingAction::RotateCredential {
                page_id,
                metadata,
                original_name,
                reference,
                next_due,
                new_secret,
            } => self.apply_rotation(
                page_id,
                metadata,
                original_name,
                reference,
                next_due,
                new_secret,
            ),
        }
    }

    fn select_add_choice(&mut self, delta: isize) {
        let last = ADD_CHOICES.len() - 1;
        self.add_choice = (self.add_choice as isize + delta).clamp(0, last as isize) as usize;
        self.status = format!("Selected: {}", ADD_CHOICES[self.add_choice]);
    }

    fn select_item(&mut self, delta: isize) {
        if self.items.is_empty() {
            return;
        }
        let last = self.items.len() - 1;
        self.item_selected = (self.item_selected as isize + delta).clamp(0, last as isize) as usize;
        self.status = format!("Selected: {}", self.items[self.item_selected].title);
    }

    fn load_items(&mut self) {
        match self.database.list_items() {
            Ok(items) => {
                self.items = items;
                self.item_selected = 0;
                self.screen = Screen::AddExisting;
                self.status = if self.items.is_empty() {
                    "No credentials found in database.".to_string()
                } else {
                    format!(
                        "Found {} credentials. Select one with ↑ / ↓ and press Enter.",
                        self.items.len()
                    )
                };
            }
            Err(error) => {
                self.status = format!("Could not list credentials: {error:#}");
            }
        }
    }

    fn create_new_credential(&mut self) {
        let name = self.form.value(0).trim().to_string();

        // Refuse a name that already exists, so the copy/delete title fallback
        // can never become ambiguous. The check runs here, before any write,
        // so a rejected add leaves the store untouched.
        match self.database.title_exists(&name) {
            Ok(true) => {
                self.screen = Screen::AddSecret;
                self.status =
                    format!("A credential named '{name}' already exists. Choose a different name.");
                return;
            }
            Ok(false) => {}
            Err(error) => {
                self.screen = Screen::AddSecret;
                self.status = format!("Could not check for a duplicate name: {error:#}");
                return;
            }
        }

        let mut secret = std::mem::take(&mut self.secret_input);

        // Refuse a secret that is already stored under another credential, so
        // the same API key is not kept twice.
        match self.database.secret_exists(&secret) {
            Ok(true) => {
                secret.zeroize();
                drop(secret);
                self.screen = Screen::AddSecret;
                self.status =
                    "That API secret is already stored for another credential.".to_string();
                return;
            }
            Ok(false) => {}
            Err(error) => {
                secret.zeroize();
                drop(secret);
                self.screen = Screen::AddSecret;
                self.status = format!("Could not check for a duplicate secret: {error:#}");
                return;
            }
        }

        let item_id = match self.database.create_item(&name, None, &secret) {
            Ok(id) => id,
            Err(error) => {
                self.screen = Screen::AddSecret;
                secret.zeroize();
                drop(secret);
                self.status =
                    format!("Credential creation failed. No Notion entry was created. ({error:#})");
                return;
            }
        };
        secret.zeroize();
        drop(secret);

        // Use sqlite://<id> as the reference format for SQLite-stored credentials
        let reference = format!("sqlite://{}", item_id);

        let credential = self.credential_from_form(reference.clone());

        match create_credential(&credential, &self.database) {
            Ok(()) => {
                self.finish_add();
                self.status = format!("Created '{name}' in database and registered it in Notion.");
            }
            Err(error) => {
                self.show_add_result(vec![
                    "The credential was created, but Notion registration failed.".to_string(),
                    String::new(),
                    format!("Credential     {name}"),
                    format!("Database ID    {item_id}"),
                    format!("Reference      {reference}"),
                    format!("Error          {error:#}"),
                    String::new(),
                    "Retry Notion registration using the reference above.".to_string(),
                ]);
            }
        }
    }

    fn register_existing(&mut self, item_id: &str, item_title: &str) {
        // Use sqlite://<id> as the reference format for SQLite-stored credentials
        let reference = format!("sqlite://{}", item_id);

        let credential = self.credential_from_form(reference.clone());
        let name = credential.name.clone();

        match create_credential(&credential, &self.database) {
            Ok(()) => {
                self.finish_add();
                self.status =
                    format!("Registered '{name}' with existing credential '{item_title}'.");
            }
            Err(error) => {
                self.show_add_result(vec![
                    "The existing credential was left unchanged, but Notion registration failed."
                        .to_string(),
                    String::new(),
                    format!("Credential     {name}"),
                    format!("Existing item  {item_title}"),
                    format!("Reference      {reference}"),
                    format!("Error          {error:#}"),
                    String::new(),
                    "Retry Notion registration using the reference above.".to_string(),
                ]);
            }
        }
    }

    fn show_add_result(&mut self, lines: Vec<String>) {
        self.finish_add();
        self.result_lines = lines;
        self.screen = Screen::AddResult;
        self.status = Screen::AddResult.hint().to_string();
    }

    fn finish_add(&mut self) {
        self.back_to_menu();
        self.status = Screen::Menu.hint().to_string();
        self.add_choice = 0;
    }

    fn apply_rotation_defaults(&mut self) {
        let last_rotated = rotation::parse_due_date(self.form.value(7))
            .unwrap_or_else(|| Local::now().date_naive());

        if self.form.value(7).trim().is_empty() {
            self.form.fields[7].1 = last_rotated.format("%Y-%m-%d").to_string();
        }

        if self.form.value(8).trim().is_empty()
            && let Some(frequency) = rotation::parse_frequency(self.form.value(6))
            && let Some(next) = rotation::add_frequency(last_rotated, frequency)
        {
            self.form.fields[8].1 = next.format("%Y-%m-%d").to_string();
        }
    }

    fn credential_from_form(&self, reference: String) -> NewCredential {
        NewCredential {
            name: self.form.value(0).trim().to_string(),
            purpose: self.form.value(1).trim().to_string(),
            credential_reference: reference,
            environment_variable: self.form.value(2).trim().to_string(),
            environment: self.form.value(3).trim().to_string(),
            repository: self.form.value(4).trim().to_string(),
            owner: self.form.value(5).trim().to_string(),
            rotation_frequency: self.form.value(6).trim().to_string(),
            last_rotated: optional_value(self.form.value(7)),
            next_rotation_due: optional_value(self.form.value(8)),
        }
    }

    fn credential_from_update_form(&self) -> NewCredential {
        NewCredential {
            name: self.form.value(0).trim().to_string(),
            purpose: self.form.value(1).trim().to_string(),
            credential_reference: self.form.value(2).trim().to_string(),
            environment_variable: self.form.value(3).trim().to_string(),
            environment: self.form.value(4).trim().to_string(),
            repository: self.form.value(5).trim().to_string(),
            owner: self.form.value(6).trim().to_string(),
            rotation_frequency: self.form.value(7).trim().to_string(),
            last_rotated: optional_value(self.form.value(8)),
            next_rotation_due: optional_value(self.form.value(9)),
        }
    }

    fn apply_update(
        &mut self,
        page_id: String,
        metadata: NewCredential,
        original_name: String,
        original_reference: Option<String>,
        mut new_secret: Option<String>,
    ) {
        let name = metadata.name.clone();

        if let Err(error) = update_credential(&page_id, &metadata, &self.database) {
            self.status = format!("Failed to update '{original_name}' in Notion: {error:#}");
            return;
        }

        let local = self.database.update_credential(
            original_reference.as_deref(),
            &original_name,
            &name,
            new_secret.as_deref(),
        );
        new_secret.zeroize();

        let status = match (local, new_secret.is_some()) {
            (Ok(true), true) => {
                format!("Updated '{name}' in Notion and replaced the local secret.")
            }
            (Ok(true), false) => format!("Updated '{name}' in Notion and the local database."),
            (Ok(false), _) => {
                format!("Updated '{name}' in Notion. No local secret was found to update.")
            }
            (Err(error), _) => format!(
                "Updated '{name}' in Notion, but the local database update failed: {error:#}"
            ),
        };

        self.refresh_update_screen(&name, status);
    }

    fn refresh_update_screen(&mut self, name: &str, status: String) {
        self.screen = Screen::Update;
        self.form = Form::new(&[]);
        self.secret_input.zeroize();

        // Loading resets the selection, so restore it by name once the list arrives.
        self.start_load(LoadRequest::Refresh {
            name: Some(name.to_string()),
            index: None,
            status,
        });
    }

    fn apply_rotation(
        &mut self,
        page_id: Option<String>,
        metadata: NewCredential,
        original_name: String,
        reference: Option<String>,
        next_due: Option<String>,
        mut new_secret: String,
    ) {
        let name = metadata.name.clone();
        let local = self.database.update_credential(
            reference.as_deref(),
            &original_name,
            &name,
            Some(&new_secret),
        );
        new_secret.zeroize();

        let notion = match page_id.as_deref() {
            Some(page_id) => update_credential(page_id, &metadata, &self.database),
            None => Ok(()),
        };

        let next_note = next_due
            .as_deref()
            .map(|due| format!(" Next rotation due {due}."))
            .unwrap_or_default();

        let status = match (page_id.is_some(), notion, local) {
            (false, _, Ok(true)) => {
                format!("Rotated '{name}' locally; it has no Notion page ID.{next_note}")
            }
            (false, _, Ok(false)) => {
                format!("No local secret was found for '{name}'.{next_note}")
            }
            (false, _, Err(error)) => {
                format!("Local rotation failed for '{name}': {error:#}")
            }
            (true, Ok(()), Ok(true)) => format!("Rotated '{name}'.{next_note}"),
            (true, Ok(()), Ok(false)) => format!(
                "Updated '{name}' in Notion, but no local secret was found to replace.{next_note}"
            ),
            (true, Ok(()), Err(error)) => {
                format!("Updated '{name}' in Notion, but the local secret update failed: {error:#}")
            }
            (true, Err(error), Ok(true)) => {
                format!("Rotated '{name}' locally, but the Notion update failed: {error:#}")
            }
            (true, Err(error), Ok(false)) => format!(
                "Notion update failed for '{name}': {error:#}. No local secret was replaced."
            ),
            (true, Err(error), Err(local_error)) => format!(
                "Notion update failed: {error:#}. Local update also failed: {local_error:#}"
            ),
        };

        self.screen = Screen::Rotate;
        self.form = Form::new(&[]);
        self.secret_input.zeroize();
        self.start_load(LoadRequest::Refresh {
            name: Some(name),
            index: None,
            status,
        });
    }

    fn copy_selected_secret(&mut self) {
        let Some(credential) = self.credentials.get(self.selected_credential) else {
            self.status = "No credential selected.".to_string();
            return;
        };

        let reference = credential
            .credential_reference
            .as_deref()
            .map(str::trim)
            .filter(|reference| !reference.is_empty());

        let Some(reference) = reference else {
            self.status = "No credential reference configured for this credential.".to_string();
            return;
        };

        match self
            .database
            .copy_secret_to_clipboard(reference, &credential.name)
        {
            Ok(CopyOutcome::Clipboard) => {
                self.status = format!(
                    "Secret copied to clipboard. It will be cleared in {CLIPBOARD_CLEAR_SECONDS} seconds."
                )
            }
            Ok(CopyOutcome::Stdout) => {
                self.status =
                    "Clipboard unavailable. Secret printed once to the terminal.".to_string()
            }
            Err(error) => {
                self.status = format!("Could not copy credential: {error:#}");
            }
        }
    }

    fn submit(&mut self) {
        match self.screen {
            Screen::Menu => {}
            Screen::Search => {
                let indices = self.search_indices();
                if indices.is_empty() {
                    self.status = "No credentials match that query.".to_string();
                    return;
                }
                let position = self.search_selected.min(indices.len() - 1);
                let index = indices[position];
                self.search_selected = position;
                self.selected_credential = index;
                self.details_offset = 0;
                self.details_origin = Screen::Search;
                self.screen = Screen::Details;
                self.status = Screen::Details.hint().to_string();
            }
            Screen::List => {
                if self.credentials.is_empty() {
                    self.status = "No credentials available.".to_string();
                } else {
                    let index = self.selected_credential.min(self.credentials.len() - 1);
                    self.selected_credential = index;
                    self.details_offset = 0;
                    self.details_origin = Screen::List;
                    self.screen = Screen::Details;
                    self.status = Screen::Details.hint().to_string();
                }
            }
            Screen::Add => {
                if self.form.fields.len() != ADD_FIELDS.len() {
                    self.form = Form::new(&ADD_FIELDS);
                }
                self.screen = Screen::AddDetails;
                self.status = Screen::AddDetails.hint().to_string();
            }
            Screen::AddDetails => {
                for (index, label) in ADD_FIELDS.iter().take(REQUIRED_ADD_FIELDS).enumerate() {
                    if self.form.value(index).trim().is_empty() {
                        self.status = format!("{label} is required.");
                        return;
                    }
                }

                for index in [7, 8] {
                    let value = self.form.value(index).trim();
                    if !value.is_empty() && !is_valid_form_date(value) {
                        self.status = format!("{} must use YYYY-MM-DD format.", ADD_FIELDS[index]);
                        return;
                    }
                }

                self.apply_rotation_defaults();

                if self.add_choice == 0 {
                    self.screen = Screen::AddSecret;
                    self.status = Screen::AddSecret.hint().to_string();
                } else {
                    self.pending_action = Some(PendingAction::LoadItems);
                    self.status = "Loading credentials from database…".to_string();
                }
            }
            Screen::AddSecret => {
                if self.secret_input.is_empty() {
                    self.status = "The API secret is required.".to_string();
                    return;
                }
                self.pending_action = Some(PendingAction::CreateItem);
                self.status = "Creating the credential and the Notion entry…".to_string();
            }
            Screen::ImportEnv => {
                if self.pending_import.is_some() {
                    self.status = "An import is already running.".to_string();
                    return;
                }

                let path = self.form.value(0).trim().to_string();
                if path.is_empty() {
                    self.status = "Path to .env is required.".to_string();
                    return;
                }

                let today = Local::now().date_naive();
                let next_due = rotation::parse_frequency(self.form.value(4))
                    .and_then(|frequency| rotation::add_frequency(today, frequency))
                    .map(|date| date.format("%Y-%m-%d").to_string());

                let defaults = ImportDefaults {
                    environment: self.form.value(1).trim().to_string(),
                    owner: self.form.value(2).trim().to_string(),
                    repository: self.form.value(3).trim().to_string(),
                    rotation_frequency: self.form.value(4).trim().to_string(),
                    last_rotated: Some(today.format("%Y-%m-%d").to_string()),
                    next_rotation_due: next_due,
                };

                self.start_import(path, defaults);
            }
            Screen::ImportResult => {}
            Screen::AddExisting => {
                if self.items.is_empty() {
                    self.status = "No credentials available to select.".to_string();
                    return;
                }
                let index = self.item_selected.min(self.items.len() - 1);
                let item = self.items[index].clone();
                self.pending_action = Some(PendingAction::RegisterExisting {
                    item_id: item.id,
                    item_title: item.title,
                });
                self.status = "Registering the selected credential in Notion…".to_string();
            }
            Screen::Update => {
                if self.credentials.is_empty() {
                    self.status = "No credentials available to update.".to_string();
                    return;
                }
                let index = self.selected_credential.min(self.credentials.len() - 1);
                self.selected_credential = index;
                self.form = update_form(&self.credentials[index]);
                self.secret_input.zeroize();
                self.screen = Screen::UpdateDetails;
                self.status = Screen::UpdateDetails.hint().to_string();
            }
            Screen::UpdateDetails => {
                for index in REQUIRED_UPDATE_FIELDS {
                    if self.form.value(index).trim().is_empty() {
                        self.status = format!("{} is required.", UPDATE_FIELDS[index]);
                        return;
                    }
                }

                for index in [8, 9] {
                    let value = self.form.value(index).trim();
                    if !value.is_empty() && !is_valid_form_date(value) {
                        self.status =
                            format!("{} must use YYYY-MM-DD format.", UPDATE_FIELDS[index]);
                        return;
                    }
                }

                self.secret_input.zeroize();
                self.screen = Screen::UpdateSecret;
                self.status = Screen::UpdateSecret.hint().to_string();
            }
            Screen::UpdateSecret => {
                let Some(credential) = self.credentials.get(self.selected_credential) else {
                    self.status = "No credential selected.".to_string();
                    return;
                };
                let page_id = credential.id.clone().filter(|id| !id.trim().is_empty());
                let original_name = credential.name.clone();
                let original_reference = credential.credential_reference.clone();

                let Some(page_id) = page_id else {
                    self.status = format!("'{original_name}' has no Notion page ID.");
                    return;
                };

                let metadata = self.credential_from_update_form();
                let new_secret = optional_value(&self.secret_input);
                self.secret_input.zeroize();
                self.pending_action = Some(PendingAction::UpdateCredential {
                    page_id,
                    metadata,
                    original_name,
                    original_reference,
                    new_secret,
                });
                self.status =
                    "Updating the credential in Notion and the local database…".to_string();
            }
            Screen::Register => {
                let item = self.form.value(0).trim().to_string();
                let name = self.form.value(1).trim().to_string();
                if item.is_empty() || name.is_empty() {
                    self.status = "Credential and Notion name are required.".to_string();
                    return;
                }
                self.status = format!("Register '{name}': Notion/database are not connected yet.");
                self.back_to_menu();
            }
            Screen::Rotate => {
                if self.credentials.is_empty() {
                    self.status = "No credentials available to rotate.".to_string();
                    return;
                }
                let index = self.selected_credential.min(self.credentials.len() - 1);
                self.selected_credential = index;
                self.secret_input.zeroize();
                self.screen = Screen::RotateSecret;
                self.status = Screen::RotateSecret.hint().to_string();
            }
            Screen::RotateSecret => {
                if self.secret_input.is_empty() {
                    self.status = "The new API secret is required.".to_string();
                    return;
                }

                let Some(credential) = self.credentials.get(self.selected_credential) else {
                    self.status = "No credential selected.".to_string();
                    return;
                };

                let page_id = credential.id.clone().filter(|id| !id.trim().is_empty());
                let name = credential.name.clone();
                let reference = credential.credential_reference.clone();
                let today = Local::now().date_naive();
                let derived_due = rotation::parse_frequency(
                    credential.rotation_frequency.as_deref().unwrap_or(""),
                )
                .and_then(|frequency| rotation::add_frequency(today, frequency))
                .map(|date| date.format("%Y-%m-%d").to_string());
                let next_due = derived_due.or_else(|| credential.next_rotation_due.clone());

                let metadata = NewCredential {
                    name: name.clone(),
                    purpose: credential.purpose.clone().unwrap_or_default(),
                    credential_reference: credential
                        .credential_reference
                        .clone()
                        .unwrap_or_default(),
                    environment_variable: credential
                        .environment_variable
                        .clone()
                        .unwrap_or_default(),
                    environment: credential.environment.clone().unwrap_or_default(),
                    repository: credential.repository.clone().unwrap_or_default(),
                    owner: credential.owner.clone().unwrap_or_default(),
                    rotation_frequency: credential.rotation_frequency.clone().unwrap_or_default(),
                    last_rotated: Some(today.format("%Y-%m-%d").to_string()),
                    next_rotation_due: next_due.clone(),
                };

                let new_secret = std::mem::take(&mut self.secret_input);
                self.pending_action = Some(PendingAction::RotateCredential {
                    page_id,
                    metadata,
                    original_name: name.clone(),
                    reference,
                    next_due,
                    new_secret,
                });
                self.status = format!("Rotating '{name}' and advancing its rotation dates…");
            }
            Screen::RotateMasterKey => {
                let confirmation = self.form.value(0).trim();
                if confirmation.to_uppercase() != "ROTATE" {
                    self.status = "Type ROTATE to confirm master key rotation.".to_string();
                    return;
                }

                if crate::crypto::master_key_is_from_env() {
                    self.status = "The master key comes from QUANTUMDATA_MASTER_KEY, so it cannot be rotated here. Change that variable and re-encrypt the database manually.".to_string();
                    return;
                }

                // Refuse before anything is stored: rotating on a keyless
                // database would overwrite the Keychain key with no way to
                // restore it afterwards.
                let Some(old_key) = self.database.key() else {
                    self.status =
                        "The database was opened without a master key; rotation is unavailable."
                            .to_string();
                    return;
                };

                match attempt_master_key_rotation(&mut self.database, old_key) {
                    MasterKeyRotation::Rotated => {
                        self.back_to_menu();
                        self.status =
                            "Master key rotated. Every stored secret was re-encrypted.".to_string();
                    }
                    MasterKeyRotation::StoreFailed(error) => {
                        self.status = format!(
                            "Master key rotation failed before anything changed: {error:#}"
                        );
                    }
                    MasterKeyRotation::RotationFailed(error) => {
                        self.status = format!(
                            "Master key rotation failed and the database was left unchanged: {error:#}"
                        );
                    }
                    MasterKeyRotation::Desynced {
                        rotation_error,
                        restore_error,
                    } => {
                        self.status = format!(
                            "CRITICAL: master key rotation failed ({rotation_error:#}) and \
                             restoring the previous key failed too ({restore_error:#}). The \
                             Keychain and the database are now out of sync — run Rotate Master \
                             Key again to re-synchronize them."
                        );
                    }
                }
            }
            Screen::RestoreBackup => {
                let path = self.form.value(0).trim();
                if path.is_empty() {
                    self.status = "Path to a backup database is required.".to_string();
                    return;
                }

                let backup_path = expand_tilde(path);
                match self.database.restore_from_backup(&backup_path) {
                    Ok(0) => {
                        self.back_to_menu();
                        self.status = format!(
                            "Restore finished: no new secrets were added from {}.",
                            backup_path.display()
                        );
                    }
                    Ok(count) => {
                        self.back_to_menu();
                        self.status = format!(
                            "Restored {} secret{} from {}.",
                            count,
                            if count == 1 { "" } else { "s" },
                            backup_path.display()
                        );
                    }
                    Err(error) => {
                        self.status = format!("Restore failed: {error:#}");
                    }
                }
            }
            Screen::WipeSecrets => {
                let confirmation = self.form.value(0).trim();
                if confirmation.to_uppercase() != "WIPE" {
                    self.status = "Type WIPE to confirm deleting every local secret.".to_string();
                    return;
                }

                match self.database.wipe_secrets() {
                    Ok(0) => {
                        self.back_to_menu();
                        self.status =
                            "No secrets to wipe; the store was already empty.".to_string();
                    }
                    Ok(count) => {
                        self.back_to_menu();
                        self.credentials.clear();
                        self.selected_credential = 0;
                        self.search_selected = 0;
                        self.status = format!(
                            "Wiped {} secret{} from the local database.",
                            count,
                            if count == 1 { "" } else { "s" }
                        );
                    }
                    Err(error) => {
                        self.status = format!("Failed to wipe secrets: {error:#}");
                    }
                }
            }
            Screen::WipeNotion => {
                let confirmation = self.form.value(0).trim();
                if confirmation.to_uppercase() != "WIPE" {
                    self.status = "Type WIPE to confirm archiving every Notion entry.".to_string();
                    return;
                }

                if self.pending_wipe_notion.is_some() {
                    self.status = "A Notion wipe is already running.".to_string();
                    return;
                }

                self.start_wipe_notion();
            }
            Screen::SetNotionApiKey => {
                let key = self.form.value(0).trim();
                if key.is_empty() {
                    self.status = "Notion API Key is required.".to_string();
                    return;
                }
                match self.database.set_notion_api_key(key) {
                    Ok(()) => {
                        self.back_to_menu();
                        self.status = "Notion API Key stored successfully.".to_string();
                    }
                    Err(error) => {
                        self.status = format!("Failed to store Notion API Key: {error:#}");
                    }
                }
            }
            Screen::DeleteNotionApiKey => {
                let confirmation = self.form.value(0).trim();
                if confirmation.to_uppercase() != "DELETE" {
                    self.status = "Type DELETE to confirm removal.".to_string();
                    return;
                }
                match self.database.delete_notion_api_key() {
                    Ok(()) => {
                        self.back_to_menu();
                        self.status = "Notion API Key deleted from database.".to_string();
                    }
                    Err(error) => {
                        self.status = format!("Failed to delete Notion API Key: {error:#}");
                    }
                }
            }
            Screen::DeleteCredential => {
                if self.credentials.is_empty() {
                    self.status = "No credentials available to delete.".to_string();
                    return;
                }
                let index = self.selected_credential.min(self.credentials.len() - 1);
                let page_id = self.credentials[index].id.clone();
                let reference = self.credentials[index].credential_reference.clone();
                let name = self.credentials[index].name.clone();

                // Resolve the local secret BEFORE archiving the Notion page.
                // Archiving is irreversible from this UI — once the page is
                // gone from the list, a failed local delete would leave an
                // orphaned secret with no way to reach it.
                let local_id = match self
                    .database
                    .resolve_credential_id(reference.as_deref(), &name)
                {
                    Ok(id) => id,
                    Err(error) => {
                        self.status = format!("Cannot delete '{name}': {error:#}");
                        return;
                    }
                };

                let archived = page_id.is_some();
                if let Some(page_id) = page_id.as_deref()
                    && let Err(error) = archive_credential(page_id, &self.database)
                {
                    self.status = format!("Failed to delete '{name}' from Notion: {error:#}");
                    return;
                }

                let (status, refresh) = match local_id {
                    Some(id) => match self.database.delete_credential_by_id(&id) {
                        Ok(true) if archived => (
                            format!("Deleted '{name}' from Notion and the local database."),
                            true,
                        ),
                        Ok(true) => (format!("Deleted '{name}' from the local database."), true),
                        Ok(false) if archived => (
                            format!(
                                "Removed '{name}' from Notion, but the local secret could not be found."
                            ),
                            true,
                        ),
                        Ok(false) => (
                            format!("The local secret for '{name}' could not be found."),
                            false,
                        ),
                        Err(error) if archived => (
                            format!(
                                "Removed '{name}' from Notion, but failed to delete the local secret: {error:#}"
                            ),
                            true,
                        ),
                        Err(error) => (format!("Failed to delete '{name}': {error:#}"), false),
                    },
                    None if archived => (
                        format!("Deleted '{name}' from Notion. No local secret was stored."),
                        true,
                    ),
                    None => (format!("No local secret found for '{name}'."), false),
                };

                if refresh {
                    self.start_load(LoadRequest::Refresh {
                        name: None,
                        index: Some(index),
                        status,
                    });
                } else {
                    self.status = status;
                }
            }
            Screen::Details => {}
            Screen::AddResult => {}
        }
    }

    fn handle_key(&mut self, code: KeyCode) -> bool {
        if self.screen == Screen::Menu {
            return self.handle_menu_key(code);
        }

        match code {
            KeyCode::Esc => match self.screen {
                Screen::Details => {
                    self.screen = match self.details_origin {
                        Screen::Search => Screen::Search,
                        _ => Screen::List,
                    };
                    self.status = self.screen.hint().to_string();
                }
                Screen::AddSecret => {
                    self.secret_input.zeroize();
                    self.screen = Screen::AddDetails;
                    self.status = "Secret entry cancelled. The secret was discarded.".to_string();
                }
                Screen::AddExisting => {
                    self.items.clear();
                    self.screen = Screen::AddDetails;
                    self.status = Screen::AddDetails.hint().to_string();
                }
                Screen::UpdateSecret => {
                    self.secret_input.zeroize();
                    self.screen = Screen::UpdateDetails;
                    self.status =
                        "Secret entry cancelled. The current secret was kept.".to_string();
                }
                Screen::RotateSecret => {
                    self.secret_input.zeroize();
                    self.screen = Screen::Rotate;
                    self.status = "Rotation cancelled. The current secret was kept.".to_string();
                }
                Screen::UpdateDetails => {
                    self.secret_input.zeroize();
                    self.screen = Screen::Update;
                    self.status = Screen::Update.hint().to_string();
                }
                Screen::AddDetails => {
                    self.secret_input.zeroize();
                    self.screen = Screen::Add;
                    self.status = Screen::Add.hint().to_string();
                }
                _ => {
                    self.back_to_menu();
                    self.status = Screen::Menu.hint().to_string();
                }
            },
            KeyCode::Tab => {
                if self.screen.is_form() {
                    self.form.next();
                }
            }
            KeyCode::BackTab => {
                if self.screen.is_form() {
                    self.form.previous();
                }
            }
            KeyCode::Up => match self.screen {
                Screen::Search => self.select_search_result(-1),
                Screen::Add => self.select_add_choice(-1),
                Screen::AddExisting => self.select_item(-1),
                Screen::Details => self.details_offset = self.details_offset.saturating_sub(1),
                Screen::AddSecret => {}
                Screen::UpdateSecret => {}
                Screen::RotateSecret => {}
                Screen::AddResult => {}
                Screen::ImportResult => {}
                _ if self.screen.is_form() => self.form.previous(),
                _ => self.select_credential(-1),
            },
            KeyCode::Down => match self.screen {
                Screen::Search => self.select_search_result(1),
                Screen::Add => self.select_add_choice(1),
                Screen::AddExisting => self.select_item(1),
                Screen::Details => self.details_offset += 1,
                Screen::AddSecret => {}
                Screen::UpdateSecret => {}
                Screen::RotateSecret => {}
                Screen::AddResult => {}
                Screen::ImportResult => {}
                _ if self.screen.is_form() => self.form.next(),
                _ => self.select_credential(1),
            },
            KeyCode::Backspace => {
                if matches!(
                    self.screen,
                    Screen::AddSecret | Screen::UpdateSecret | Screen::RotateSecret
                ) {
                    self.secret_input.pop();
                } else if self.screen.is_form() {
                    self.form.backspace();
                    if self.screen == Screen::Search {
                        self.search_selected = 0;
                    }
                }
            }
            KeyCode::Char(character) => {
                if matches!(
                    self.screen,
                    Screen::AddSecret | Screen::UpdateSecret | Screen::RotateSecret
                ) {
                    self.secret_input.push(character);
                } else if self.screen.is_form() {
                    self.form.push(character);
                    if self.screen == Screen::Search {
                        self.search_selected = 0;
                    }
                } else if self.screen == Screen::List && (character == 'r' || character == 'R') {
                    if self.pending_load.is_some() {
                        self.status = "A refresh is already in progress.".to_string();
                    } else {
                        self.start_load(LoadRequest::Refresh {
                            name: None,
                            index: None,
                            status: String::new(),
                        });
                    }
                } else if self.screen == Screen::Details && (character == 'c' || character == 'C') {
                    self.pending_action = Some(PendingAction::CopySecret);
                } else if character == 'q' || character == 'Q' {
                    self.back_to_menu();
                    self.status = Screen::Menu.hint().to_string();
                }
            }
            KeyCode::Enter => self.submit(),
            _ => {}
        }
        false
    }

    fn handle_menu_key(&mut self, code: KeyCode) -> bool {
        match code {
            KeyCode::Up => {
                self.selected = self.selected.saturating_sub(1);
                self.status = format!("Highlighted: {}", MENU_ITEMS[self.selected]);
            }
            KeyCode::Down => {
                self.selected = (self.selected + 1).min(MENU_ITEMS.len() - 1);
                self.status = format!("Highlighted: {}", MENU_ITEMS[self.selected]);
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                let screen = match self.selected {
                    0 => Screen::Add,
                    1 => Screen::ImportEnv,
                    2 => Screen::Search,
                    3 => Screen::List,
                    4 => Screen::Update,
                    5 => Screen::Register,
                    6 => Screen::Rotate,
                    7 => Screen::RotateMasterKey,
                    8 => Screen::RestoreBackup,
                    9 => Screen::WipeSecrets,
                    10 => Screen::WipeNotion,
                    11 => Screen::SetNotionApiKey,
                    12 => Screen::DeleteNotionApiKey,
                    13 => Screen::DeleteCredential,
                    _ => return true,
                };
                self.open(screen);
            }
            KeyCode::Char('q') | KeyCode::Char('Q') => return true,
            _ => {}
        }
        false
    }

    fn render(&mut self, frame: &mut Frame) {
        let area = frame.area();
        frame.render_widget(Block::default().style(Style::default().bg(BG)), area);

        let inner = Rect {
            x: area.x + 1,
            y: area.y + 1,
            width: area.width.saturating_sub(2),
            height: area.height.saturating_sub(2),
        };

        let footer_height = 3.min(inner.height);
        let body_floor = 5.min(inner.height.saturating_sub(footer_height));
        let header_height = 6.min(inner.height.saturating_sub(footer_height + body_floor));
        let body_height = inner.height.saturating_sub(header_height + footer_height);

        let layout = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(header_height),
                Constraint::Length(body_height),
                Constraint::Length(footer_height),
            ])
            .split(inner);

        render_header(frame, layout[0]);

        // The store-health banner only appears when something needs flagging.
        // A healthy store shows no banner at all, so the header stays clean and
        // the warning only takes space when it matters.
        let banner = self.store_banner();
        let mut body_area = layout[1];
        if let Some(banner) = banner.as_ref()
            && body_area.height > 3
        {
            // Border (2) + one content line = 3 rows.
            let sections = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(3), Constraint::Min(3)])
                .split(body_area);
            render_store_banner(frame, sections[0], banner);
            body_area = sections[1];
        }

        self.render_body(frame, body_area);

        render_status(frame, layout[2], &self.status);
    }

    fn render_body(&mut self, frame: &mut Frame, area: Rect) {
        match self.screen {
            Screen::Menu => {
                let alerts = self.rotation_alerts();
                let mut menu_area = area;

                if !alerts.is_empty() && menu_area.height >= 8 {
                    let visible = if alerts.len() > 4 { 3 } else { alerts.len() };
                    let alert_height = (visible as u16 + 2).min(menu_area.height - 4);
                    let sections = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([Constraint::Length(alert_height), Constraint::Min(3)])
                        .split(menu_area);
                    render_rotation_panel(frame, sections[0], &alerts);
                    menu_area = sections[1];
                }

                let items = MENU_ITEMS
                    .iter()
                    .map(|item| ListItem::new(format!("  {item}")))
                    .collect();
                render_selectable_list(
                    frame,
                    menu_area,
                    self.screen.title(),
                    items,
                    self.selected,
                    None,
                );
            }
            Screen::Add => self.render_add_choice(frame, area),
            Screen::AddDetails => self.render_form(
                frame,
                area,
                "Secrets stay in local SQLite database; Notion stores metadata.",
            ),
            Screen::AddSecret => self.render_secret(frame, area),
            Screen::AddExisting => self.render_add_existing(frame, area),
            Screen::AddResult => self.render_add_result(frame, area),
            Screen::ImportEnv => self.render_form(
                frame,
                area,
                "Reads KEY=VALUE lines, stores each secret locally, then registers metadata in Notion.",
            ),
            Screen::ImportResult => self.render_add_result(frame, area),
            Screen::Search => self.render_search(frame, area),
            Screen::List => {
                let items = credential_items(&self.credentials);
                render_selectable_list(
                    frame,
                    area,
                    self.screen.title(),
                    items,
                    self.selected_credential,
                    Some("No credentials found. Add one to get started."),
                );
            }
            Screen::Details => {
                self.render_details(frame, area);
            }
            Screen::Update => {
                let items = credential_items(&self.credentials);
                render_selectable_list(
                    frame,
                    area,
                    self.screen.title(),
                    items,
                    self.selected_credential,
                    Some("No credentials available to update."),
                );
            }
            Screen::UpdateDetails => self.render_form(
                frame,
                area,
                "Changes are written to Notion; the secret stays in the local SQLite database.",
            ),
            Screen::UpdateSecret => self.render_update_secret(frame, area),
            Screen::Register => self.render_form(
                frame,
                area,
                "Link an existing credential without re-entering secrets.",
            ),
            Screen::Rotate => {
                let items = credential_items(&self.credentials);
                render_selectable_list(
                    frame,
                    area,
                    self.screen.title(),
                    items,
                    self.selected_credential,
                    Some("No credentials available to rotate."),
                );
            }
            Screen::RotateSecret => self.render_rotate_secret(frame, area),
            Screen::RotateMasterKey => self.render_form(
                frame,
                area,
                "Generates a new 32-byte master key, re-encrypts every stored secret, and replaces the Keychain entry. The old key is discarded.",
            ),
            Screen::RestoreBackup => self.render_form(
                frame,
                area,
                "Restores secrets from a backup database (for example data/credentials.db.locked-*). The backup must open with the current master key.",
            ),
            Screen::WipeSecrets => self.render_form(
                frame,
                area,
                "Deletes every secret from the local SQLite database. Notion entries and the Notion API key are left untouched. This cannot be undone.",
            ),
            Screen::WipeNotion => self.render_form(
                frame,
                area,
                "Archives every credential page in the Notion data source. Local secrets and the Notion API key are left untouched. This cannot be undone.",
            ),
            Screen::DeleteCredential => {
                let items = credential_items(&self.credentials);
                render_selectable_list(
                    frame,
                    area,
                    self.screen.title(),
                    items,
                    self.selected_credential,
                    Some("No credentials available to delete."),
                );
            }
            Screen::SetNotionApiKey => self.render_form(
                frame,
                area,
                "Enter your Notion API key. It will be stored in the local SQLite database.",
            ),
            Screen::DeleteNotionApiKey => self.render_form(
                frame,
                area,
                "Type DELETE to confirm removal of the Notion API Key from the local database.",
            ),
        }
    }

    fn render_form(&self, frame: &mut Frame, area: Rect, note: &str) {
        let visible_rows = area.height.saturating_sub(2) as usize;
        let mut lines = form_lines(&self.form, visible_rows.saturating_sub(2));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("  {note}"),
            Style::default().fg(MUTED),
        )));
        frame.render_widget(
            Paragraph::new(lines)
                .style(Style::default().bg(PANEL_BG))
                .block(panel(self.screen.title())),
            area,
        );
    }

    fn render_add_choice(&self, frame: &mut Frame, area: Rect) {
        let sections = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(3)])
            .split(area);

        let prompt = Paragraph::new(Line::from(Span::styled(
            "  How would you like to store this credential?",
            Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
        )))
        .style(Style::default().bg(PANEL_BG))
        .block(panel(self.screen.title()));

        frame.render_widget(prompt, sections[0]);

        let items = ADD_CHOICES
            .iter()
            .map(|choice| ListItem::new(format!("  {choice}")))
            .collect();

        render_selectable_list(
            frame,
            sections[1],
            "STORAGE OPTION",
            items,
            self.add_choice,
            None,
        );
    }

    fn render_secret(&self, frame: &mut Frame, area: Rect) {
        let name = self.form.value(0).trim();

        let lines = vec![
            Line::from(vec![
                Span::styled("  Credential  ", Style::default().fg(MUTED)),
                Span::styled(
                    name.to_string(),
                    Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("  Secret      ", Style::default().fg(MUTED)),
                Span::styled(
                    "••••••••",
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                ),
                Span::styled("▌", Style::default().fg(ACCENT)),
                Span::styled("  (hidden)", Style::default().fg(MUTED)),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "  The secret is never rendered, logged, or sent to Notion.",
                Style::default().fg(MUTED),
            )),
            Line::from(Span::styled(
                "  It is discarded immediately after the create attempt.",
                Style::default().fg(MUTED),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "  Enter to create · Esc to cancel and discard",
                Style::default().fg(ACCENT),
            )),
        ];

        frame.render_widget(
            Paragraph::new(lines)
                .style(Style::default().bg(PANEL_BG))
                .block(accent_panel(self.screen.title())),
            area,
        );
    }

    fn render_update_secret(&self, frame: &mut Frame, area: Rect) {
        let name = self.form.value(0).trim();

        let mut lines = vec![
            Line::from(vec![
                Span::styled("  Credential  ", Style::default().fg(MUTED)),
                Span::styled(
                    name.to_string(),
                    Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(""),
        ];

        if self.secret_input.is_empty() {
            lines.push(Line::from(vec![
                Span::styled("  New secret  ", Style::default().fg(MUTED)),
                Span::styled(
                    "unchanged",
                    Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                ),
                Span::styled("▌", Style::default().fg(ACCENT)),
            ]));
        } else {
            lines.push(Line::from(vec![
                Span::styled("  New secret  ", Style::default().fg(MUTED)),
                Span::styled(
                    "••••••••",
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                ),
                Span::styled("▌", Style::default().fg(ACCENT)),
                Span::styled("  (hidden)", Style::default().fg(MUTED)),
            ]));
        }

        lines.extend([
            Line::from(""),
            Line::from(Span::styled(
                "  Leave the field empty and press Enter to keep the current secret.",
                Style::default().fg(MUTED),
            )),
            Line::from(Span::styled(
                "  Secrets are never rendered, logged, or sent to Notion.",
                Style::default().fg(MUTED),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "  Enter to save · Esc to cancel",
                Style::default().fg(ACCENT),
            )),
        ]);

        frame.render_widget(
            Paragraph::new(lines)
                .style(Style::default().bg(PANEL_BG))
                .block(accent_panel(self.screen.title())),
            area,
        );
    }

    fn render_rotate_secret(&self, frame: &mut Frame, area: Rect) {
        let credential = self.credentials.get(self.selected_credential);
        let name = credential.map(|item| item.name.as_str()).unwrap_or("");
        let frequency = credential
            .and_then(|item| item.rotation_frequency.as_deref())
            .unwrap_or("—");
        let due = credential
            .and_then(rotation::effective_due_date)
            .map(|date| date.format("%Y-%m-%d").to_string())
            .unwrap_or_else(|| "—".to_string());

        let lines = vec![
            Line::from(vec![
                Span::styled("  Credential  ", Style::default().fg(MUTED)),
                Span::styled(
                    name.to_string(),
                    Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Frequency   ", Style::default().fg(MUTED)),
                Span::styled(frequency.to_string(), Style::default().fg(TEXT)),
            ]),
            Line::from(vec![
                Span::styled("  Current due ", Style::default().fg(MUTED)),
                Span::styled(due, Style::default().fg(AMBER)),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("  New secret  ", Style::default().fg(MUTED)),
                Span::styled(
                    "••••••••",
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                ),
                Span::styled("▌", Style::default().fg(ACCENT)),
                Span::styled("  (hidden)", Style::default().fg(MUTED)),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "  Enter replaces the local secret and sets Last Rotated to today.",
                Style::default().fg(MUTED),
            )),
            Line::from(Span::styled(
                "  Next Rotation Due advances by the rotation frequency.",
                Style::default().fg(MUTED),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "  Enter to rotate · Esc to cancel",
                Style::default().fg(ACCENT),
            )),
        ];

        frame.render_widget(
            Paragraph::new(lines)
                .style(Style::default().bg(PANEL_BG))
                .block(accent_panel(self.screen.title())),
            area,
        );
    }

    fn render_add_existing(&self, frame: &mut Frame, area: Rect) {
        let items = self
            .items
            .iter()
            .map(|item| {
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("  {:<36}", truncate(&item.title, 36)),
                        Style::default().fg(TEXT),
                    ),
                    Span::styled(format!("  {}", item.id), Style::default().fg(MUTED)),
                ]))
            })
            .collect();

        render_selectable_list(
            frame,
            area,
            self.screen.title(),
            items,
            self.item_selected,
            Some("No credentials found in database."),
        );
    }

    fn render_add_result(&self, frame: &mut Frame, area: Rect) {
        let lines: Vec<Line<'static>> = self
            .result_lines
            .iter()
            .map(|line| Line::from(Span::styled(format!("  {line}"), Style::default().fg(TEXT))))
            .collect();

        frame.render_widget(
            Paragraph::new(lines)
                .style(Style::default().bg(PANEL_BG).fg(TEXT))
                .block(accent_panel(self.screen.title()))
                .wrap(Wrap { trim: false }),
            area,
        );
    }

    fn render_search(&self, frame: &mut Frame, area: Rect) {
        let sections = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(4), Constraint::Min(3)])
            .split(area);

        let query_line = Line::from(vec![
            Span::styled(
                "  Query  ",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                self.form.value(0).to_string(),
                Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
            ),
            Span::styled("▌", Style::default().fg(ACCENT)),
        ]);
        let note = Line::from(Span::styled(
            "  Filters as you type · ↑ / ↓ select · Enter view details",
            Style::default().fg(MUTED),
        ));

        frame.render_widget(
            Paragraph::new(vec![query_line, note])
                .style(Style::default().bg(PANEL_BG))
                .block(panel(self.screen.title())),
            sections[0],
        );

        let matches = self.search_matches();
        let selected = if matches.is_empty() {
            0
        } else {
            self.search_selected.min(matches.len() - 1)
        };
        let items = matches
            .iter()
            .map(|credential| credential_item(credential))
            .collect();

        render_selectable_list(
            frame,
            sections[1],
            "RESULTS",
            items,
            selected,
            Some("No credentials match that query."),
        );
    }

    fn render_details(&mut self, frame: &mut Frame, area: Rect) {
        let Some(credential) = self.credentials.get(self.selected_credential) else {
            frame.render_widget(
                Paragraph::new("No credential selected.")
                    .style(Style::default().fg(MUTED))
                    .block(accent_panel(self.screen.title())),
                area,
            );
            return;
        };

        let inner_width = area.width.saturating_sub(2) as usize;
        let value_width = inner_width.saturating_sub(28);

        let status = credential.status.as_deref().unwrap_or("Unknown");
        let badge = format!(" {} ", status.to_uppercase());
        let badge_width = badge.chars().count();
        let name_width = inner_width.saturating_sub(badge_width + 5).max(1);
        let name = truncate(&credential.name, name_width);
        let gap = inner_width.saturating_sub(4 + name.chars().count() + badge_width);

        let header = vec![
            Line::from(vec![
                Span::styled(
                    format!("  {name}"),
                    Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
                ),
                Span::raw(" ".repeat(gap)),
                Span::styled(badge, status_badge_style(status)),
                Span::raw("  "),
            ]),
            Line::from(Span::styled(
                format!(" {} ", "─".repeat(inner_width.saturating_sub(2))),
                Style::default().fg(BORDER),
            )),
        ];

        let mut lines = vec![
            detail_line(
                "Environment",
                credential.environment.as_deref(),
                value_width,
            ),
            detail_line("Purpose", credential.purpose.as_deref(), value_width),
            detail_line("Owner", credential.owner.as_deref(), value_width),
            detail_line("Repository", credential.repository.as_deref(), value_width),
            detail_line(
                "Environment Variable",
                credential.environment_variable.as_deref(),
                value_width,
            ),
            detail_line(
                "Credential Reference",
                credential.credential_reference.as_deref(),
                value_width,
            ),
            detail_line(
                "Rotation Frequency",
                credential.rotation_frequency.as_deref(),
                value_width,
            ),
            detail_line(
                "Last Rotated",
                credential.last_rotated.as_deref(),
                value_width,
            ),
            detail_line(
                "Next Rotation Due",
                credential.next_rotation_due.as_deref(),
                value_width,
            ),
            detail_line("Created At", credential.created_at.as_deref(), value_width),
            detail_line(
                "Last Updated",
                credential.updated_at.as_deref(),
                value_width,
            ),
        ];

        let inner = Rect {
            x: area.x + 1,
            y: area.y + 1,
            width: area.width.saturating_sub(2),
            height: area.height.saturating_sub(2),
        };
        let header_height = 2.min(inner.height);
        let body_height = inner.height.saturating_sub(header_height);

        let max_offset = lines.len().saturating_sub(body_height as usize);
        self.details_offset = self.details_offset.min(max_offset);
        lines.drain(..self.details_offset);

        let header_area = Rect {
            height: header_height,
            ..inner
        };
        let body_area = Rect {
            y: inner.y + header_height,
            height: body_height,
            ..inner
        };

        frame.render_widget(accent_panel(self.screen.title()), area);
        frame.render_widget(
            Paragraph::new(header).style(Style::default().bg(PANEL_BG)),
            header_area,
        );
        frame.render_widget(
            Paragraph::new(lines).style(Style::default().bg(PANEL_BG).fg(TEXT)),
            body_area,
        );
    }
}

/// Outcome of a master key rotation attempt.
enum MasterKeyRotation {
    /// The database was re-encrypted; the Keychain holds the new key.
    Rotated,
    /// The new key could not be stored; nothing changed anywhere.
    StoreFailed(anyhow::Error),
    /// Re-encryption failed; the database is unchanged and the Keychain was
    /// restored to the previous key.
    RotationFailed(anyhow::Error),
    /// Re-encryption failed AND the Keychain restore failed: the Keychain and
    /// the database are out of sync. Running the rotation again re-syncs them
    /// (it overwrites the Keychain key and re-encrypts the database with it).
    Desynced {
        rotation_error: anyhow::Error,
        restore_error: anyhow::Error,
    },
}

/// Stores the new key first: if the database rotation then fails, the
/// (unchanged) database still opens because the old key can be restored. The
/// reverse order would risk a database sealed under a key the Keychain does
/// not hold, with no way back.
fn attempt_master_key_rotation(database: &mut Database, old_key: Key) -> MasterKeyRotation {
    let new_key = crate::crypto::generate_master_key();

    if let Err(error) = crate::crypto::store_master_key(&new_key) {
        return MasterKeyRotation::StoreFailed(error);
    }

    match database.rotate_master_key(&new_key) {
        Ok(()) => MasterKeyRotation::Rotated,
        Err(rotation_error) => match crate::crypto::store_master_key(&old_key) {
            Ok(()) => MasterKeyRotation::RotationFailed(rotation_error),
            Err(restore_error) => MasterKeyRotation::Desynced {
                rotation_error,
                restore_error,
            },
        },
    }
}

// Restores the terminal even if the app panics mid-TUI; without this a panic
// would leave the terminal in raw mode on the alternate screen.
fn install_panic_hook() {
    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        original_hook(info);
    }));
}

fn restore_terminal(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
) -> Result<(), Box<dyn std::error::Error>> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

fn run_dashboard(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    database: Database,
) -> Result<(), Box<dyn std::error::Error>> {
    terminal.hide_cursor()?;
    show_splash(terminal)?;
    show_dashboard(terminal, database)
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Load configuration and the master key before touching the terminal so
    // early failures never leave raw mode enabled.
    let settings = crate::config::Settings::load()?;
    let master_key = crate::crypto::load_master_key()?;
    let database = Database::open_with_key(&settings.db_path, master_key)?;

    install_panic_hook();
    enable_raw_mode()?;

    let terminal = (|| -> io::Result<Terminal<CrosstermBackend<io::Stdout>>> {
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        Terminal::new(CrosstermBackend::new(stdout))
    })();

    let mut terminal = match terminal {
        Ok(terminal) => terminal,
        Err(error) => {
            let _ = disable_raw_mode();
            return Err(error.into());
        }
    };

    let result = run_dashboard(&mut terminal, database);
    let restored = restore_terminal(&mut terminal);

    result?;
    restored?;
    Ok(())
}

fn show_splash(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>) -> io::Result<()> {
    let start = Instant::now();

    loop {
        let elapsed = start.elapsed();
        terminal.draw(|frame| render_splash(frame, elapsed))?;

        if elapsed >= SPLASH_DURATION {
            break;
        }

        let wait = SPLASH_DURATION.saturating_sub(elapsed).min(SPLASH_FRAME);

        if event::poll(wait)? {
            match event::read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => break,
                _ => {}
            }
        }
    }

    Ok(())
}

fn render_splash(frame: &mut Frame, elapsed: Duration) {
    let area = frame.area();
    frame.render_widget(Block::default().style(Style::default().bg(BG)), area);

    let millis = elapsed.as_millis() as usize;

    let wordmark: Vec<Span<'static>> = "QuantumData"
        .chars()
        .enumerate()
        .map(|(index, character)| {
            let color = SPLASH_COLORS[(millis / 90 + index) % SPLASH_COLORS.len()];
            Span::styled(
                character.to_string(),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            )
        })
        .collect();

    let subtitle = "API CREDENTIAL MANAGER";
    let revealed = ((millis.saturating_sub(250)) / 18).min(subtitle.len());
    let subtitle = &subtitle[..revealed];

    let scan_width = (area.width.saturating_sub(12) as usize).min(46);
    let scan_line = if scan_width >= 8 {
        let head = (millis / 35) % scan_width;
        let spans = (0..scan_width)
            .map(|index| {
                let distance = index.abs_diff(head);
                let style = if distance == 0 {
                    Style::default().fg(TEXT).add_modifier(Modifier::BOLD)
                } else if distance <= 3 {
                    Style::default().fg(ACCENT)
                } else {
                    Style::default().fg(BORDER)
                };
                Span::styled("━", style)
            })
            .collect::<Vec<_>>();

        Line::from(spans)
    } else {
        Line::from("")
    };

    let spinner = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let dots = ".".repeat((millis / 250) % 4);
    let status = format!(
        "{}  Initializing secure vault{}",
        spinner[(millis / 80) % spinner.len()],
        dots
    );

    let mut lines = vec![
        Line::from(""),
        Line::from(wordmark),
        Line::from(Span::styled(
            subtitle.to_string(),
            Style::default().fg(MUTED),
        )),
        Line::from(""),
        scan_line,
        Line::from(""),
        Line::from(Span::styled(status, Style::default().fg(AMBER))),
    ];

    if millis > 700 {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "press any key to continue",
            Style::default().fg(MUTED),
        )));
    }

    let top_padding = area.height.saturating_sub(lines.len() as u16) / 2;
    let mut content = vec![Line::from(""); top_padding as usize];
    content.append(&mut lines);

    frame.render_widget(
        Paragraph::new(content)
            .alignment(Alignment::Center)
            .style(Style::default().bg(BG)),
        area,
    );
}

fn suspend_tui(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>) -> io::Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

fn resume_tui(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>) -> io::Result<()> {
    enable_raw_mode()?;
    execute!(terminal.backend_mut(), EnterAlternateScreen)?;
    terminal.hide_cursor()?;
    terminal.clear()?;
    Ok(())
}

fn show_dashboard(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    database: Database,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut dashboard = Dashboard::new(database);
    dashboard.notify_rotation = true;
    dashboard.start_load(LoadRequest::Startup);

    loop {
        terminal.draw(|frame| dashboard.render(frame))?;

        let timeout = if dashboard.has_pending_work() {
            Duration::from_millis(50)
        } else {
            Duration::from_millis(250)
        };

        if event::poll(timeout)?
            && let Event::Key(key) = event::read()?
            && key.kind != KeyEventKind::Release
        {
            if dashboard.handle_key(key.code) {
                break;
            }

            if let Some(action) = dashboard.take_pending_action() {
                suspend_tui(terminal)?;
                dashboard.perform_action(action);
                resume_tui(terminal)?;
                terminal.draw(|frame| dashboard.render(frame))?;
            }
        }

        dashboard.poll_background();
    }

    Ok(())
}

fn credential_matches(credential: &Credential, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }

    [
        Some(credential.name.as_str()),
        credential.service.as_deref(),
        credential.username.as_deref(),
        credential.owner.as_deref(),
        credential.environment.as_deref(),
        credential.repository.as_deref(),
        credential.environment_variable.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|value| value.to_lowercase().contains(query))
}

fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }

    PathBuf::from(path)
}

fn run_import(
    db_path: &Path,
    key: Option<Key>,
    env_path: &Path,
    display_path: &str,
    defaults: &ImportDefaults,
) -> std::result::Result<ImportOutcome, String> {
    let contents = std::fs::read_to_string(env_path)
        .map_err(|error| format!("Could not read {}: {error}", env_path.display()))?;
    let parsed = env_import::parse(&contents);

    let database =
        Database::open_with_optional_key(db_path, key).map_err(|error| format!("{error:#}"))?;

    let mut local_items: HashMap<String, String> = database
        .list_items()
        .map_err(|error| format!("{error:#}"))?
        .into_iter()
        .map(|item| (item.title.to_lowercase(), item.id))
        .collect();

    let registered = crate::notion::list_credentials(&database).unwrap_or_default();
    let mut registered_names: HashSet<String> = registered
        .iter()
        .map(|credential| credential.name.to_lowercase())
        .collect();
    let mut registered_references: HashSet<String> = registered
        .iter()
        .filter_map(|credential| credential.credential_reference.clone())
        .collect();

    let mut outcome = ImportOutcome {
        skipped: parsed.skipped,
        ..ImportOutcome::default()
    };

    for entry in parsed.entries {
        let key_lower = entry.key.to_lowercase();

        let item_id = match local_items.get(&key_lower) {
            Some(id) => id.clone(),
            None => match database.create_item(&entry.key, None, &entry.value) {
                Ok(id) => {
                    local_items.insert(key_lower.clone(), id.clone());
                    id
                }
                Err(error) => {
                    outcome.failed.push(format!("{}: {error:#}", entry.key));
                    continue;
                }
            },
        };

        let reference = format!("sqlite://{item_id}");
        if registered_references.contains(&reference) {
            outcome
                .skipped
                .push(format!("{}: already registered in Notion", entry.key));
            continue;
        }

        // The Notion entry already exists under this name. When its reference
        // still points at a row that is gone (the local database was replaced
        // or reset), the entry is unusable: every copy fails with "no secret
        // found". Repairing the reference is what makes it work again.
        if let Some(existing) = registered
            .iter()
            .find(|credential| credential.name.to_lowercase() == key_lower)
        {
            let dangling = match existing.credential_reference.as_deref() {
                Some(existing_reference) => {
                    let id = existing_reference
                        .trim()
                        .strip_prefix("sqlite://")
                        .unwrap_or(existing_reference.trim());
                    !database
                        .contains_secret(id)
                        .map_err(|error| format!("{error:#}"))?
                }
                None => true,
            };

            if dangling {
                let Some(page_id) = existing.id.as_deref().filter(|id| !id.trim().is_empty())
                else {
                    outcome.failed.push(format!(
                        "{}: the Notion entry has no page ID, so its reference cannot be repaired",
                        entry.key
                    ));
                    continue;
                };

                match update_credential_reference(page_id, &reference, &database) {
                    Ok(()) => {
                        registered_references.insert(reference.clone());
                        outcome.repaired.push(format!(
                            "{}: repointed from '{}' to '{reference}'",
                            entry.key,
                            existing.credential_reference.as_deref().unwrap_or("(none)")
                        ));
                    }
                    Err(error) => outcome.failed.push(format!(
                        "{}: could not repair the reference: {error:#}",
                        entry.key
                    )),
                }
                continue;
            }

            outcome
                .skipped
                .push(format!("{}: already registered in Notion", entry.key));
            continue;
        }

        let credential = NewCredential {
            name: entry.key.clone(),
            purpose: format!("Imported from {display_path}"),
            credential_reference: reference.clone(),
            environment_variable: entry.key.clone(),
            environment: defaults.environment.clone(),
            repository: defaults.repository.clone(),
            owner: defaults.owner.clone(),
            rotation_frequency: defaults.rotation_frequency.clone(),
            last_rotated: defaults.last_rotated.clone(),
            next_rotation_due: defaults.next_rotation_due.clone(),
        };

        match create_credential(&credential, &database) {
            Ok(()) => {
                registered_names.insert(key_lower);
                registered_references.insert(reference);
                outcome.imported.push(entry.key);
            }
            Err(error) => outcome.failed.push(format!("{}: {error:#}", entry.key)),
        }
    }

    Ok(outcome)
}

fn panel(title: &str) -> Block<'static> {
    Block::default()
        .title(Line::from(Span::styled(
            format!(" {title} "),
            Style::default().fg(MUTED).add_modifier(Modifier::BOLD),
        )))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(BORDER))
        .style(Style::default().bg(PANEL_BG))
}

fn accent_panel(title: &str) -> Block<'static> {
    Block::default()
        .title(Line::from(Span::styled(
            format!(" {title} "),
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(BORDER))
        .style(Style::default().bg(PANEL_BG))
}

fn status_badge_style(status: &str) -> Style {
    match status.to_lowercase().as_str() {
        "active" => Style::default().fg(ACCENT).bg(BADGE_ACTIVE_BG),
        "inactive" => Style::default().fg(AMBER).bg(BADGE_INACTIVE_BG),
        "revoked" => Style::default().fg(DANGER).bg(BADGE_REVOKED_BG),
        _ => Style::default().fg(MUTED).bg(SELECT_BG),
    }
    .add_modifier(Modifier::BOLD)
}

fn render_header(frame: &mut Frame, area: Rect) {
    let lines = vec![
        Line::from(Span::styled(
            "API CREDENTIAL MANAGER",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Securely manage your developer credentials.",
            Style::default().fg(TEXT),
        )),
        Line::from(Span::styled(
            "Secrets stay in local SQLite database; Notion stores metadata.",
            Style::default().fg(MUTED),
        )),
    ];

    let header = Paragraph::new(lines)
        .style(Style::default().bg(PANEL_BG))
        .block(
            Block::default()
                .title(Line::from(Span::styled(
                    " NOTION + SQLITE ",
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                )))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(BORDER))
                .style(Style::default().bg(PANEL_BG)),
        );

    frame.render_widget(header, area);
}

fn render_status(frame: &mut Frame, area: Rect, status: &str) {
    let footer = Paragraph::new(Line::from(Span::styled(
        status.to_string(),
        Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
    )))
    .style(Style::default().bg(PANEL_BG))
    .block(
        Block::default()
            .title(Line::from(Span::styled(
                " STATUS ",
                Style::default().fg(MUTED).add_modifier(Modifier::BOLD),
            )))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(BORDER))
            .style(Style::default().bg(PANEL_BG)),
    );

    frame.render_widget(footer, area);
}

fn render_selectable_list(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    items: Vec<ListItem<'static>>,
    selected: usize,
    empty_message: Option<&str>,
) {
    if items.is_empty() {
        if let Some(message) = empty_message {
            let paragraph = Paragraph::new(Line::from(Span::styled(
                format!("  {message}"),
                Style::default().fg(MUTED),
            )))
            .style(Style::default().bg(PANEL_BG))
            .block(panel(title));
            frame.render_widget(paragraph, area);
        }
        return;
    }

    let visible_rows = area.height.saturating_sub(2) as usize;
    let offset = selected.saturating_sub(visible_rows.saturating_sub(1));
    let mut state = ListState::default()
        .with_offset(offset)
        .with_selected(Some(selected.min(items.len() - 1)));

    let list = List::new(items)
        .style(Style::default().bg(PANEL_BG).fg(TEXT))
        .block(panel(title))
        .highlight_style(
            Style::default()
                .bg(SELECT_BG)
                .fg(ACCENT)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("➜ ");

    frame.render_stateful_widget(list, area, &mut state);
}

fn detail_line(label: &str, value: Option<&str>, width: usize) -> Line<'static> {
    let value = value
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("—");

    Line::from(vec![
        Span::styled(format!("  {label:<24}"), Style::default().fg(MUTED)),
        Span::styled(truncate(value, width), Style::default().fg(TEXT)),
    ])
}

fn optional_value(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// Form dates must be a canonical `YYYY-MM-DD` (chrono would also accept
/// `2026-1-1`, which Notion then rejects) or a full RFC 3339 timestamp.
fn is_valid_form_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    let canonical_date = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit);

    if canonical_date {
        // Rejects shaped-but-impossible dates such as 2026-99-99.
        return rotation::parse_due_date(value).is_some();
    }

    chrono::DateTime::parse_from_rfc3339(value).is_ok()
}

fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        value.to_string()
    } else {
        value
            .chars()
            .take(max.saturating_sub(1))
            .chain(['…'])
            .collect()
    }
}

fn credential_items(credentials: &[Credential]) -> Vec<ListItem<'static>> {
    credentials.iter().map(credential_item).collect()
}

fn update_form(credential: &Credential) -> Form {
    let mut form = Form::new(&UPDATE_FIELDS);

    let values = [
        Some(credential.name.as_str()),
        credential.purpose.as_deref(),
        credential.credential_reference.as_deref(),
        credential.environment_variable.as_deref(),
        credential.environment.as_deref(),
        credential.repository.as_deref(),
        credential.owner.as_deref(),
        credential.rotation_frequency.as_deref(),
        credential.last_rotated.as_deref(),
        credential.next_rotation_due.as_deref(),
    ];

    for ((_, field), value) in form.fields.iter_mut().zip(values) {
        if let Some(value) = value {
            field.push_str(value);
        }
    }

    form
}

fn credential_item(credential: &Credential) -> ListItem<'static> {
    let status = credential.status.as_deref().unwrap_or("Unknown");
    let environment = credential.environment.as_deref().unwrap_or("—");

    let status_style = match status.to_lowercase().as_str() {
        "active" => Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        "inactive" => Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        "revoked" => Style::default().fg(DANGER).add_modifier(Modifier::BOLD),
        _ => Style::default().fg(MUTED),
    };

    ListItem::new(Line::from(vec![
        Span::styled(
            format!("  {:<32}", truncate(&credential.name, 32)),
            Style::default().fg(TEXT),
        ),
        Span::styled(format!("[{:<10}]", status.to_uppercase()), status_style),
        Span::styled(
            format!("  {:<14}", truncate(environment, 14)),
            Style::default().fg(MUTED),
        ),
    ]))
}

fn render_store_banner(frame: &mut Frame, area: Rect, banner: &StoreBanner) {
    // Banners only render for warning states. The frame and title match the
    // header panel (dim border, green bold title) so the banner reads as part
    // of the app chrome rather than a red alarm; the per-segment colours below
    // still carry the severity of each value.
    let border_color = BORDER;
    let title_color = ACCENT;
    let label = "STORE · ATTENTION";

    let spans: Vec<Span> = std::iter::once(Span::styled("  ", Style::default().fg(title_color)))
        .chain(banner.segments.iter().map(|segment| {
            let style = match segment.tone {
                SegmentTone::Good => Style::default().fg(ACCENT),
                SegmentTone::Bad => Style::default().fg(DANGER).add_modifier(Modifier::BOLD),
                SegmentTone::Muted => Style::default().fg(MUTED),
            };
            Span::styled(segment.text.clone(), style)
        }))
        .collect();

    let line = Line::from(spans);

    frame.render_widget(
        Paragraph::new(line)
            .style(Style::default().bg(PANEL_BG))
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(Line::from(Span::styled(
                        format!(" {label} "),
                        Style::default()
                            .fg(title_color)
                            .add_modifier(Modifier::BOLD),
                    )))
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(border_color))
                    .style(Style::default().bg(PANEL_BG)),
            ),
        area,
    );
}

fn render_rotation_panel(frame: &mut Frame, area: Rect, alerts: &[RotationAlert]) {
    let visible = if alerts.len() > 4 { 3 } else { alerts.len() };

    let mut lines: Vec<Line<'static>> = alerts
        .iter()
        .take(visible)
        .map(|alert| {
            let color = if alert.is_overdue() { DANGER } else { AMBER };
            Line::from(vec![
                Span::styled(
                    format!("  {:<28}", truncate(&alert.name, 28)),
                    Style::default().fg(TEXT),
                ),
                Span::styled(
                    alert.label(),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
            ])
        })
        .collect();

    if alerts.len() > visible {
        lines.push(Line::from(Span::styled(
            format!("  +{} more", alerts.len() - visible),
            Style::default().fg(MUTED),
        )));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .style(Style::default().bg(PANEL_BG))
            .block(panel("ROTATION DUE")),
        area,
    );
}

fn applescript_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
}

fn form_lines(form: &Form, visible_rows: usize) -> Vec<Line<'static>> {
    let offset = form.active.saturating_sub(visible_rows.saturating_sub(1));

    form.fields
        .iter()
        .enumerate()
        .skip(offset)
        .map(|(index, (label, value))| {
            let active = index == form.active;
            let label_style = Style::default().fg(if active { ACCENT } else { MUTED });
            let mut value_style = Style::default().fg(TEXT);
            if active {
                value_style = value_style.add_modifier(Modifier::BOLD);
            }

            let mut spans = vec![
                Span::styled(format!("  {label:<24}"), label_style),
                Span::styled(value.clone(), value_style),
            ];
            if active {
                spans.push(Span::styled("▌", Style::default().fg(ACCENT)));
            }

            Line::from(spans)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    fn test_database() -> (Database, NamedTempFile) {
        let file = NamedTempFile::new().expect("failed to create temp file");
        let database = Database::open(file.path()).expect("failed to open test database");
        (database, file)
    }

    /// Flattens a banner's segments into a single string for assertions.
    fn banner_text(banner: &StoreBanner) -> String {
        banner
            .segments
            .iter()
            .map(|segment| segment.text.as_str())
            .collect()
    }

    fn sample_credential() -> Credential {
        Credential {
            id: Some("page-1".into()),
            name: "OpenAI".into(),
            description: None,
            service: None,
            username: None,
            status: Some("Active".into()),
            purpose: Some("Model access".into()),
            credential_reference: Some("sqlite://row-1".into()),
            environment_variable: Some("OPENAI_API_KEY".into()),
            environment: Some("Local".into()),
            repository: Some("example/repo".into()),
            owner: Some("Owner".into()),
            rotation_frequency: Some("Every 90 days".into()),
            last_rotated: Some("2026-01-01".into()),
            next_rotation_due: None,
            created_at: None,
            updated_at: None,
        }
    }

    fn updatable_dashboard() -> Dashboard {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);
        dashboard.credentials = vec![sample_credential()];
        dashboard.screen = Screen::Update;
        dashboard
    }

    fn filled_dashboard() -> Dashboard {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);
        dashboard.open(Screen::Add);
        dashboard.submit();

        let values = [
            "Test Credential",
            "Testing",
            "TEST_API_KEY",
            "Local",
            "example/repo",
            "Owner",
            "Every 90 days",
        ];

        for (index, value) in values.iter().enumerate() {
            dashboard.form.fields[index].1 = (*value).to_string();
        }

        dashboard
    }

    #[test]
    fn store_banner_warns_when_the_store_is_empty() {
        let (database, _file) = test_database();
        let dashboard = Dashboard::new(database);

        let banner = dashboard.store_banner().expect("empty store must warn");
        let detail = banner_text(&banner);

        assert!(detail.contains("0 secrets"), "{detail}");
        assert!(detail.contains("EMPTY"), "{detail}");
        // A zero count and an empty store must be flagged as problems.
        assert!(
            banner
                .segments
                .iter()
                .any(|segment| segment.tone == SegmentTone::Bad),
            "{detail}"
        );
        // The line must stay short enough not to truncate in the panel.
        assert!(detail.len() <= 70, "detail too long: {detail}");
    }

    #[test]
    fn store_banner_flags_a_missing_notion_key() {
        let file = NamedTempFile::new().expect("failed to create temp file");
        let database =
            Database::open_with_key(file.path(), [7u8; 32]).expect("failed to open database");
        database
            .create_item("OpenAI", None, "secret")
            .expect("failed to create item");
        let dashboard = Dashboard::new(database);

        let banner = dashboard.store_banner().expect("missing token must warn");
        let detail = banner_text(&banner);

        assert!(detail.contains("notion missing"), "{detail}");
        let notion = banner
            .segments
            .iter()
            .find(|segment| segment.text.contains("notion"))
            .expect("notion segment");
        assert_eq!(notion.tone, SegmentTone::Bad);
    }

    #[test]
    fn store_banner_is_hidden_when_everything_is_healthy() {
        let file = NamedTempFile::new().expect("failed to create temp file");
        let database =
            Database::open_with_key(file.path(), [7u8; 32]).expect("failed to open database");
        database
            .create_item("OpenAI", None, "secret")
            .expect("failed to create item");
        database
            .set_notion_api_key("ntn_test")
            .expect("failed to store notion key");
        let dashboard = Dashboard::new(database);

        // Healthy store: no banner at all, so the UI stays clean.
        assert!(dashboard.store_banner().is_none());
    }

    #[test]
    fn add_defaults_to_create_new() {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);
        dashboard.open(Screen::Add);

        assert_eq!(dashboard.add_choice, 0);
        assert_eq!(ADD_CHOICES[0], "Create a new credential");

        dashboard.submit();
        assert_eq!(dashboard.screen, Screen::AddDetails);
    }

    #[test]
    fn create_path_advances_to_secret_entry() {
        let mut dashboard = filled_dashboard();

        dashboard.submit();

        assert_eq!(dashboard.screen, Screen::AddSecret);
        assert!(dashboard.pending_action.is_none());
    }

    #[test]
    fn create_path_requires_each_required_field() {
        let mut dashboard = filled_dashboard();
        dashboard.form.fields[0].1.clear();

        dashboard.submit();

        assert_eq!(dashboard.screen, Screen::AddDetails);
        assert_eq!(dashboard.status, "Name is required.");
    }

    #[test]
    fn secret_input_is_not_echoed_or_stored_in_the_form() {
        let mut dashboard = filled_dashboard();
        dashboard.submit();

        for character in "super-secret".chars() {
            dashboard.handle_key(KeyCode::Char(character));
        }

        assert_eq!(dashboard.secret_input, "super-secret");
        assert!(!dashboard.status.contains("super-secret"));
        assert_eq!(dashboard.form.value(0), "Test Credential");
    }

    #[test]
    fn cancelling_secret_entry_discards_it() {
        let mut dashboard = filled_dashboard();
        dashboard.submit();
        dashboard.handle_key(KeyCode::Char('x'));

        dashboard.handle_key(KeyCode::Esc);

        assert_eq!(dashboard.screen, Screen::AddDetails);
        assert!(dashboard.secret_input.is_empty());
        assert_eq!(dashboard.form.value(0), "Test Credential");
    }

    #[test]
    fn confirming_secret_requests_creation_without_running_it() {
        let mut dashboard = filled_dashboard();
        dashboard.submit();
        dashboard.handle_key(KeyCode::Char('x'));

        dashboard.handle_key(KeyCode::Enter);

        assert_eq!(dashboard.pending_action, Some(PendingAction::CreateItem));
        assert_eq!(dashboard.secret_input, "x");
    }

    #[test]
    fn existing_path_requests_item_listing() {
        let mut dashboard = filled_dashboard();
        dashboard.add_choice = 1;

        dashboard.submit();

        assert_eq!(dashboard.pending_action, Some(PendingAction::LoadItems));
    }

    #[test]
    fn existing_path_registers_the_highlighted_item() {
        let mut dashboard = filled_dashboard();
        dashboard.add_choice = 1;
        dashboard.screen = Screen::AddExisting;
        dashboard.items = vec![
            SecretItem {
                id: "one".into(),
                title: "First".into(),
            },
            SecretItem {
                id: "two".into(),
                title: "Second".into(),
            },
        ];
        dashboard.select_item(1);

        dashboard.submit();

        assert_eq!(
            dashboard.pending_action,
            Some(PendingAction::RegisterExisting {
                item_id: "two".into(),
                item_title: "Second".into(),
            })
        );
    }

    #[test]
    fn escaping_the_choice_screen_returns_to_the_menu() {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);
        dashboard.open(Screen::Add);

        dashboard.handle_key(KeyCode::Esc);

        assert_eq!(dashboard.screen, Screen::Menu);
    }

    #[test]
    fn result_screen_clears_the_collected_secret() {
        let mut dashboard = filled_dashboard();
        dashboard.submit();
        dashboard.handle_key(KeyCode::Char('s'));

        dashboard.show_add_result(vec!["Partial failure details".into()]);

        assert_eq!(dashboard.screen, Screen::AddResult);
        assert!(dashboard.secret_input.is_empty());
        assert_eq!(dashboard.result_lines, ["Partial failure details"]);

        dashboard.handle_key(KeyCode::Esc);

        assert_eq!(dashboard.screen, Screen::Menu);
        assert!(dashboard.result_lines.is_empty());
    }

    #[test]
    fn search_covers_owner_environment_repository_and_variable_name() {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);
        dashboard.credentials = vec![sample_credential()];
        dashboard.screen = Screen::Search;
        dashboard.form = Form::new(&["Query"]);

        for query in ["owner", "local", "example/repo", "openai_api_key", "openai"] {
            dashboard.form.fields[0].1 = query.to_string();
            assert_eq!(
                dashboard.search_indices(),
                vec![0],
                "query '{query}' should match"
            );
        }

        dashboard.form.fields[0].1 = "databricks".to_string();
        assert!(dashboard.search_indices().is_empty());
    }

    #[test]
    fn env_import_stores_local_secrets_and_reports_each_outcome() {
        let (database, _file) = test_database();
        database
            .create_item("ALREADY_STORED", None, "old")
            .expect("failed to create existing item");

        let directory = tempfile::tempdir().expect("failed to create temp directory");
        let env_path = directory.path().join(".env");
        std::fs::write(
            &env_path,
            "NEW_KEY=never-print-me\nALREADY_STORED=duplicate\nEMPTY=\n# comment\n",
        )
        .expect("failed to write env file");

        let mut dashboard = Dashboard::new(database);
        dashboard.open(Screen::ImportEnv);
        dashboard.form.fields[0].1 = env_path.display().to_string();
        dashboard.submit();

        assert!(dashboard.pending_import.is_some());

        for _ in 0..200 {
            dashboard.poll_background();
            if !dashboard.has_pending_work() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        assert!(!dashboard.has_pending_work());
        assert_eq!(dashboard.screen, Screen::ImportResult);

        let items = dashboard
            .database
            .list_items()
            .expect("failed to list items");
        assert_eq!(items.len(), 2);
        assert!(items.iter().any(|item| item.title == "NEW_KEY"));

        let report = dashboard.result_lines.join("\n");
        assert!(report.contains("Skipped 1"), "{report}");
        assert!(report.contains("Failed 2"), "{report}");
        assert!(report.contains("ALREADY_STORED:"), "{report}");
        assert!(!report.contains("never-print-me"), "{report}");
    }

    #[test]
    fn date_validation_rejects_impossible_dates() {
        assert!(is_valid_form_date("2026-01-01"));
        assert!(is_valid_form_date("2026-01-01T10:00:00Z"));
        assert!(!is_valid_form_date("2026-99-99"));
        assert!(!is_valid_form_date("2026-1-1"));
        assert!(!is_valid_form_date("2026-01-01Tgarbage"));
        assert!(!is_valid_form_date("01/02/2026"));
        assert!(!is_valid_form_date("2026-01-01 10:00"));
    }

    #[test]
    fn invalid_optional_date_blocks_the_flow() {
        let mut dashboard = filled_dashboard();
        dashboard.form.fields[7].1 = "next tuesday".into();

        dashboard.submit();

        assert_eq!(dashboard.screen, Screen::AddDetails);
        assert_eq!(dashboard.status, "Last Rotated must use YYYY-MM-DD format.");

        let mut dashboard = filled_dashboard();
        dashboard.form.fields[8].1 = "2026-99-99".into();

        dashboard.submit();

        assert_eq!(dashboard.screen, Screen::AddDetails);
        assert_eq!(
            dashboard.status,
            "Next Rotation Due must use YYYY-MM-DD format."
        );
    }

    #[test]
    fn metadata_maps_optional_dates_only_when_present() {
        let dashboard = filled_dashboard();

        let credential = dashboard.credential_from_form("sqlite://vault/item/credential".into());

        assert_eq!(credential.name, "Test Credential");
        assert_eq!(credential.environment_variable, "TEST_API_KEY");
        assert_eq!(credential.environment, "Local");
        assert!(credential.last_rotated.is_none());
        assert!(credential.next_rotation_due.is_none());

        let mut dashboard = filled_dashboard();
        dashboard.form.fields[7].1 = "2026-01-01".into();

        let credential = dashboard.credential_from_form("sqlite://vault/item/credential".into());

        assert_eq!(credential.last_rotated.as_deref(), Some("2026-01-01"));
    }

    #[test]
    fn add_derives_rotation_dates_from_frequency() {
        let mut dashboard = filled_dashboard();
        dashboard.form.fields[6].1 = "Every 90 days".into();

        dashboard.submit();

        let today = Local::now().date_naive();
        let expected = rotation::add_frequency(
            today,
            rotation::parse_frequency("Every 90 days").expect("frequency should parse"),
        )
        .expect("due date should be derived");

        assert_eq!(
            dashboard.form.value(7),
            today.format("%Y-%m-%d").to_string()
        );
        assert_eq!(
            dashboard.form.value(8),
            expected.format("%Y-%m-%d").to_string()
        );
        assert_eq!(dashboard.screen, Screen::AddSecret);
    }

    #[test]
    fn add_derives_rotation_dates_from_an_explicit_last_rotation() {
        let mut dashboard = filled_dashboard();
        dashboard.form.fields[6].1 = "Every 30 days".into();
        dashboard.form.fields[7].1 = "2026-01-01".into();

        dashboard.submit();

        assert_eq!(dashboard.form.value(8), "2026-01-31");
    }

    #[test]
    fn add_keeps_explicit_rotation_dates() {
        let mut dashboard = filled_dashboard();
        dashboard.form.fields[7].1 = "2026-01-01".into();
        dashboard.form.fields[8].1 = "2026-04-01".into();

        dashboard.submit();

        assert_eq!(dashboard.form.value(7), "2026-01-01");
        assert_eq!(dashboard.form.value(8), "2026-04-01");
    }

    #[test]
    fn update_opens_a_prefilled_metadata_form() {
        let mut dashboard = updatable_dashboard();

        dashboard.submit();

        assert_eq!(dashboard.screen, Screen::UpdateDetails);
        assert_eq!(dashboard.form.value(0), "OpenAI");
        assert_eq!(dashboard.form.value(1), "Model access");
        assert_eq!(dashboard.form.value(2), "sqlite://row-1");
        assert_eq!(dashboard.form.value(3), "OPENAI_API_KEY");
        assert_eq!(dashboard.form.value(4), "Local");
        assert_eq!(dashboard.form.value(7), "Every 90 days");
        assert_eq!(dashboard.form.value(8), "2026-01-01");
        assert_eq!(dashboard.form.value(9), "");
    }

    #[test]
    fn update_requires_name_and_reference() {
        let mut dashboard = updatable_dashboard();
        dashboard.submit();
        dashboard.form.fields[2].1.clear();

        dashboard.submit();

        assert_eq!(dashboard.screen, Screen::UpdateDetails);
        assert_eq!(dashboard.status, "Credential Reference is required.");
    }

    #[test]
    fn update_rejects_invalid_dates() {
        let mut dashboard = updatable_dashboard();
        dashboard.submit();
        dashboard.form.fields[9].1 = "next tuesday".into();

        dashboard.submit();

        assert_eq!(dashboard.screen, Screen::UpdateDetails);
        assert_eq!(
            dashboard.status,
            "Next Rotation Due must use YYYY-MM-DD format."
        );
    }

    #[test]
    fn update_advances_to_secret_entry_without_requiring_a_secret() {
        let mut dashboard = updatable_dashboard();
        dashboard.submit();

        dashboard.submit();

        assert_eq!(dashboard.screen, Screen::UpdateSecret);
        assert!(dashboard.secret_input.is_empty());
        assert!(dashboard.pending_action.is_none());
    }

    #[test]
    fn update_carries_metadata_and_keeps_the_secret_when_empty() {
        let mut dashboard = updatable_dashboard();
        dashboard.submit();
        dashboard.form.fields[7].1 = "Every 30 days".into();
        dashboard.submit();

        dashboard.handle_key(KeyCode::Enter);

        match dashboard.pending_action {
            Some(PendingAction::UpdateCredential {
                ref page_id,
                ref metadata,
                ref original_name,
                ref original_reference,
                ref new_secret,
            }) => {
                assert_eq!(page_id, "page-1");
                assert_eq!(metadata.rotation_frequency, "Every 30 days");
                assert_eq!(metadata.credential_reference, "sqlite://row-1");
                assert_eq!(original_name, "OpenAI");
                assert_eq!(original_reference.as_deref(), Some("sqlite://row-1"));
                assert!(new_secret.is_none());
            }
            ref other => panic!("unexpected action: {other:?}"),
        }
        assert!(dashboard.secret_input.is_empty());
    }

    #[test]
    fn update_secret_is_hidden_and_discarded_on_cancel() {
        let mut dashboard = updatable_dashboard();
        dashboard.submit();
        dashboard.submit();

        for character in "new-secret".chars() {
            dashboard.handle_key(KeyCode::Char(character));
        }

        assert_eq!(dashboard.secret_input, "new-secret");
        assert!(!dashboard.status.contains("new-secret"));

        dashboard.handle_key(KeyCode::Esc);

        assert_eq!(dashboard.screen, Screen::UpdateDetails);
        assert!(dashboard.secret_input.is_empty());
    }

    #[test]
    fn update_carries_a_replacement_secret_separately() {
        let mut dashboard = updatable_dashboard();
        dashboard.submit();
        dashboard.submit();

        for character in "rotated".chars() {
            dashboard.handle_key(KeyCode::Char(character));
        }
        dashboard.handle_key(KeyCode::Enter);

        match dashboard.pending_action {
            Some(PendingAction::UpdateCredential {
                ref metadata,
                ref new_secret,
                ..
            }) => {
                assert_eq!(new_secret.as_deref(), Some("rotated"));
                assert_eq!(metadata.owner, "Owner");
                assert!(!metadata.purpose.contains("rotated"));
            }
            ref other => panic!("unexpected action: {other:?}"),
        }
        assert!(dashboard.secret_input.is_empty());
    }

    #[test]
    fn update_without_a_page_id_is_refused() {
        let mut dashboard = updatable_dashboard();
        dashboard.credentials[0].id = None;
        dashboard.submit();
        dashboard.submit();

        dashboard.submit();

        assert_eq!(dashboard.screen, Screen::UpdateSecret);
        assert_eq!(dashboard.status, "'OpenAI' has no Notion page ID.");
        assert!(dashboard.pending_action.is_none());
    }

    #[test]
    fn rotate_requires_a_new_secret() {
        let mut dashboard = updatable_dashboard();
        dashboard.screen = Screen::Rotate;

        dashboard.submit();
        assert_eq!(dashboard.screen, Screen::RotateSecret);

        dashboard.submit();
        assert_eq!(dashboard.screen, Screen::RotateSecret);
        assert_eq!(dashboard.status, "The new API secret is required.");
        assert!(dashboard.pending_action.is_none());
    }

    #[test]
    fn rotate_stages_the_secret_and_advances_dates() {
        let mut dashboard = updatable_dashboard();
        dashboard.screen = Screen::Rotate;

        dashboard.submit();
        for character in "rotated".chars() {
            dashboard.handle_key(KeyCode::Char(character));
        }
        assert_eq!(dashboard.secret_input, "rotated");
        assert!(!dashboard.status.contains("rotated"));

        dashboard.handle_key(KeyCode::Enter);

        let today = Local::now().date_naive();
        let today_text = today.format("%Y-%m-%d").to_string();
        let expected_due = rotation::add_frequency(
            today,
            rotation::parse_frequency("Every 90 days").expect("frequency should parse"),
        )
        .expect("due date should be derived")
        .format("%Y-%m-%d")
        .to_string();

        match dashboard.pending_action {
            Some(PendingAction::RotateCredential {
                ref page_id,
                ref metadata,
                ref next_due,
                ref new_secret,
                ..
            }) => {
                assert_eq!(page_id.as_deref(), Some("page-1"));
                assert_eq!(new_secret, "rotated");
                assert_eq!(metadata.last_rotated.as_deref(), Some(today_text.as_str()));
                assert_eq!(
                    metadata.next_rotation_due.as_deref(),
                    Some(expected_due.as_str())
                );
                assert_eq!(next_due.as_deref(), Some(expected_due.as_str()));
            }
            ref other => panic!("unexpected action: {other:?}"),
        }
        assert!(dashboard.secret_input.is_empty());
    }

    #[test]
    fn rotate_keeps_an_existing_due_date_without_a_frequency() {
        let mut dashboard = updatable_dashboard();
        dashboard.credentials[0].rotation_frequency = None;
        dashboard.credentials[0].next_rotation_due = Some("2026-07-01".into());
        dashboard.screen = Screen::Rotate;

        dashboard.submit();
        for character in "rotated".chars() {
            dashboard.handle_key(KeyCode::Char(character));
        }
        dashboard.handle_key(KeyCode::Enter);

        match dashboard.pending_action {
            Some(PendingAction::RotateCredential {
                ref metadata,
                ref next_due,
                ..
            }) => {
                assert_eq!(metadata.next_rotation_due.as_deref(), Some("2026-07-01"));
                assert_eq!(next_due.as_deref(), Some("2026-07-01"));
            }
            ref other => panic!("unexpected action: {other:?}"),
        }
    }

    #[test]
    fn cancelling_rotation_discards_the_secret() {
        let mut dashboard = updatable_dashboard();
        dashboard.screen = Screen::Rotate;

        dashboard.submit();
        for character in "rotated".chars() {
            dashboard.handle_key(KeyCode::Char(character));
        }
        dashboard.handle_key(KeyCode::Esc);

        assert_eq!(dashboard.screen, Screen::Rotate);
        assert!(dashboard.secret_input.is_empty());
        assert!(dashboard.pending_action.is_none());
    }

    #[test]
    fn escapes_notification_text_for_applescript() {
        assert_eq!(applescript_escape("a \"b\" \\ c"), "a \\\"b\\\" \\\\ c");
        assert_eq!(applescript_escape("line\nbreak"), "line break");
    }

    #[test]
    fn menu_selects_the_rotate_master_key_screen() {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);
        dashboard.selected = 7;

        dashboard.handle_key(KeyCode::Enter);

        assert_eq!(dashboard.screen, Screen::RotateMasterKey);
        assert_eq!(dashboard.form.value(0), "");
    }

    #[test]
    fn menu_selects_the_restore_backup_screen() {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);
        dashboard.selected = 8;

        dashboard.handle_key(KeyCode::Enter);

        assert_eq!(dashboard.screen, Screen::RestoreBackup);
        assert_eq!(dashboard.form.value(0), "");
    }

    #[test]
    fn menu_selects_the_wipe_secrets_screen() {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);
        dashboard.selected = 9;

        dashboard.handle_key(KeyCode::Enter);

        assert_eq!(dashboard.screen, Screen::WipeSecrets);
        assert_eq!(dashboard.form.value(0), "");
    }

    #[test]
    fn menu_selects_the_wipe_notion_screen() {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);
        dashboard.selected = 10;

        dashboard.handle_key(KeyCode::Enter);

        assert_eq!(dashboard.screen, Screen::WipeNotion);
        assert_eq!(dashboard.form.value(0), "");
    }

    #[test]
    fn create_rejects_a_duplicate_name() {
        let (database, _file) = test_database();
        database
            .create_item("Test Credential", None, "sk-existing")
            .expect("failed to seed item");

        let mut dashboard = filled_dashboard();
        dashboard.database = database;
        dashboard.screen = Screen::AddSecret;
        dashboard.secret_input = "sk-new".to_string();

        dashboard.perform_action(PendingAction::CreateItem);

        // The existing store must be unchanged and the user sent back to the
        // secret screen with an explanatory status.
        assert_eq!(dashboard.screen, Screen::AddSecret);
        assert_eq!(
            dashboard.status,
            "A credential named 'Test Credential' already exists. Choose a different name."
        );
    }

    #[test]
    fn create_rejects_a_duplicate_secret() {
        let (database, _file) = test_database();
        database
            .create_item("OpenAI", None, "sk-shared")
            .expect("failed to seed item");

        let mut dashboard = filled_dashboard();
        dashboard.database = database;
        dashboard.screen = Screen::AddSecret;
        dashboard.secret_input = "sk-shared".to_string();

        dashboard.perform_action(PendingAction::CreateItem);

        assert_eq!(dashboard.screen, Screen::AddSecret);
        assert_eq!(
            dashboard.status,
            "That API secret is already stored for another credential."
        );
        // The secret input is zeroized on rejection.
        assert!(dashboard.secret_input.is_empty());
    }

    #[test]
    fn wipe_notion_requires_typing_wipe() {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);
        dashboard.open(Screen::WipeNotion);
        dashboard.form.fields[0].1 = "no".into();

        dashboard.submit();

        // Wrong confirmation must not start the archive job.
        assert_eq!(dashboard.screen, Screen::WipeNotion);
        assert_eq!(
            dashboard.status,
            "Type WIPE to confirm archiving every Notion entry."
        );
        assert!(dashboard.pending_wipe_notion.is_none());
    }

    #[test]
    fn wipe_notion_starts_the_background_job() {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);
        dashboard.open(Screen::WipeNotion);
        dashboard.form.fields[0].1 = "WIPE".into();

        dashboard.submit();

        assert!(dashboard.pending_wipe_notion.is_some());
        assert!(dashboard.has_pending_work());

        // Drain the worker so it does not outlive the temp database. Without a
        // Notion key the job fails, which is enough to prove it was started.
        for _ in 0..200 {
            dashboard.poll_background();
            if !dashboard.has_pending_work() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!dashboard.has_pending_work());
    }

    #[test]
    fn wipe_secrets_requires_typing_wipe() {
        let (database, _file) = test_database();
        database
            .create_item("OpenAI", None, "sk-openai")
            .expect("failed to create item");
        let mut dashboard = Dashboard::new(database);
        dashboard.open(Screen::WipeSecrets);
        dashboard.form.fields[0].1 = "no".into();

        dashboard.submit();

        // Wrong confirmation must not delete anything.
        assert_eq!(dashboard.screen, Screen::WipeSecrets);
        assert_eq!(
            dashboard.status,
            "Type WIPE to confirm deleting every local secret."
        );
    }

    #[test]
    fn wipe_secrets_deletes_every_local_secret() {
        let (database, _file) = test_database();
        database
            .create_item("OpenAI", None, "sk-openai")
            .expect("failed to create item");
        database
            .create_item("NVIDIA", None, "nvapi-nvidia")
            .expect("failed to create item");
        assert_eq!(database.stored_secret_count().expect("count"), 2);

        let removed = database.wipe_secrets().expect("wipe should succeed");

        assert_eq!(removed, 2);
        assert_eq!(database.stored_secret_count().expect("count"), 0);
    }

    #[test]
    fn wipe_secrets_keeps_the_notion_api_key() {
        let file = NamedTempFile::new().expect("failed to create temp file");
        let database =
            Database::open_with_key(file.path(), [7u8; 32]).expect("failed to open database");
        database
            .create_item("OpenAI", None, "sk-openai")
            .expect("failed to create item");
        database
            .set_notion_api_key("ntn_test")
            .expect("failed to store notion key");

        database.wipe_secrets().expect("wipe should succeed");

        assert_eq!(database.stored_secret_count().expect("count"), 0);
        assert_eq!(
            database.get_notion_api_key().expect("read key").as_deref(),
            Some("ntn_test")
        );
    }

    #[test]
    fn wipe_secrets_through_the_form_clears_the_store() {
        let (database, _file) = test_database();
        database
            .create_item("OpenAI", None, "sk-openai")
            .expect("failed to create item");
        let mut dashboard = Dashboard::new(database);
        dashboard.credentials = vec![sample_credential()];
        dashboard.open(Screen::WipeSecrets);
        dashboard.form.fields[0].1 = "WIPE".into();

        dashboard.submit();

        assert_eq!(dashboard.screen, Screen::Menu);
        assert_eq!(dashboard.status, "Wiped 1 secret from the local database.");
        assert!(dashboard.credentials.is_empty());
        assert_eq!(dashboard.database.stored_secret_count().expect("count"), 0);
    }

    #[test]
    fn master_key_rotation_requires_typing_rotate() {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);
        dashboard.open(Screen::RotateMasterKey);
        dashboard.form.fields[0].1 = "no".into();

        dashboard.submit();

        assert_eq!(dashboard.screen, Screen::RotateMasterKey);
        assert_eq!(
            dashboard.status,
            "Type ROTATE to confirm master key rotation."
        );
        assert!(dashboard.pending_action.is_none());
    }

    // Hermetic by construction: this test database is opened WITHOUT a master
    // key, so the rotation flow must refuse before any Keychain access. The
    // guard is what keeps a mistaken rotation from overwriting the stored key.
    #[test]
    fn master_key_rotation_refuses_a_keyless_database_before_touching_the_keychain() {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);
        dashboard.open(Screen::RotateMasterKey);
        dashboard.form.fields[0].1 = "ROTATE".into();

        dashboard.submit();

        assert_eq!(dashboard.screen, Screen::RotateMasterKey);
        assert!(
            dashboard.status.contains("without a master key"),
            "unexpected status: {}",
            dashboard.status
        );
        assert!(dashboard.pending_action.is_none());
    }

    #[test]
    fn delete_refuses_ambiguous_local_secrets_before_touching_notion() {
        let (database, _file) = test_database();
        database
            .create_item("OpenAI", None, "one")
            .expect("failed to create item");
        database
            .create_item("OpenAI", None, "two")
            .expect("failed to create item");

        let mut dashboard = Dashboard::new(database);
        dashboard.screen = Screen::DeleteCredential;
        dashboard.credentials = vec![sample_credential()];

        dashboard.submit();

        // The resolution failure must win over the Notion archive attempt; a
        // Notion error here would mean the page was archived despite the
        // ambiguous local delete.
        assert!(
            dashboard.status.starts_with("Cannot delete"),
            "unexpected status: {}",
            dashboard.status
        );
        assert!(dashboard.status.contains("Multiple local secrets"));
    }

    #[test]
    fn rotation_alerts_come_from_due_dates() {
        let (database, _file) = test_database();
        let mut dashboard = Dashboard::new(database);

        let mut overdue = sample_credential();
        overdue.name = "Overdue".into();
        overdue.next_rotation_due = Some("2020-01-01".into());

        let mut derived = sample_credential();
        derived.name = "Derived".into();
        derived.next_rotation_due = None;
        derived.last_rotated = Some("2020-01-01".into());
        derived.rotation_frequency = Some("Every 30 days".into());

        dashboard.credentials = vec![overdue, derived];
        let alerts = dashboard.rotation_alerts();

        assert_eq!(alerts.len(), 2);
        assert!(alerts.iter().all(|alert| alert.is_overdue()));
    }
}
