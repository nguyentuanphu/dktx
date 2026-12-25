using System.Runtime.Versioning;
using System.Text;
using Dktx.Helper.Core;

namespace Dktx.Helper.Tray;

[SupportedOSPlatform("windows")]
internal static class TrayDialogs
{
    internal static Button MakeActionButton(string text, DialogResult dialogResult = DialogResult.None)
    {
        return new Button
        {
            Text = text,
            DialogResult = dialogResult,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(92, 34),
            Padding = new Padding(12, 5, 12, 5),
            Margin = new Padding(6, 0, 0, 0),
        };
    }

    public static bool ShowConsentPrompt(HelperConsentRequest request)
    {
        var actionLabel = request.Kind switch
        {
            HelperConsentKind.Rdp => "Remote Desktop (mstsc.exe)",
            HelperConsentKind.ImportSshKey => "Import SSH Key into DPAPI Local Vault",
            HelperConsentKind.DeleteSshKey => "Delete SSH Key from DPAPI Local Vault",
            HelperConsentKind.TrustServerTicketKey => "Trust Control Plane SSH Ticket Signing Key",
            HelperConsentKind.AdminTunnel => "SSH Tunnel to Remote HNMO Admin Panel",
            HelperConsentKind.SelfUpdate => "Install Verified HVR Update & Restart",
            HelperConsentKind.EraseLocalData =>
                "ERASE ALL Local HVR Data (HVR-Remote, legacy dktx-helper, Local Server DB & master.key, SSH Keys, Pairing Token)\r\n" +
                "/ XÓA TOÀN BỘ dữ liệu HVR cục bộ (bao gồm thư mục cũ dktx-helper, DB & master.key local, khóa SSH, Pairing Token)",
            _ => "SSH Terminal Session",
        };

        var title = request.Kind == HelperConsentKind.EraseLocalData
            ? "HNMO VPS Remote (HVR) — Erase Local Data / Xóa dữ liệu cục bộ"
            : "HNMO VPS Remote (HVR) — Connection Consent";

        var message = new StringBuilder()
            .AppendLine($"Allow {actionLabel}?")
            .AppendLine()
            .AppendLine($"Target: {request.DisplayName}")
            .AppendLine($"Address: {request.Host}:{request.Port}")
            .AppendLine($"Username: {request.Username}")
            .AppendLine($"Request Origin: {request.Origin}")
            .AppendLine()
            .Append(request.Kind == HelperConsentKind.EraseLocalData
                ? "EN: Oracle Cloud resources & remote 24/7 VPS are untouched.\r\nVI: Tài nguyên Oracle Cloud và VPS 24/7 từ xa KHÔNG bị ảnh hưởng."
                : "Only approve connections you initiated from HNMO VPS Remote (HVR).")
            .ToString();

        var result = MessageBox.Show(
            message,
            title,
            MessageBoxButtons.YesNo,
            request.Kind == HelperConsentKind.EraseLocalData ? MessageBoxIcon.Warning : MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button2);
        return result == DialogResult.Yes;
    }

    public static bool ShowHostKeyTrustPrompt(SshHostKeyInfo hostKey, string? previouslyPinnedFingerprint)
    {
        var mismatchWarning = previouslyPinnedFingerprint is not null
            ? $"WARNING: HOST KEY CHANGED!\r\nExpected: {previouslyPinnedFingerprint}\r\nReceived: {hostKey.FingerprintSha256}\r\n\r\n"
            : "First connection to this SSH host. Verify the fingerprint before trusting:\r\n\r\n";

        var message =
            $"{mismatchWarning}" +
            $"Host: {hostKey.Host}:{hostKey.Port}\r\n" +
            $"Algorithm: {hostKey.Algorithm} ({hostKey.KeyLength} bits)\r\n" +
            $"SHA-256 Fingerprint: {hostKey.FingerprintSha256}\r\n\r\n" +
            "Trust and pin this host key?";

        var result = MessageBox.Show(
            message,
            "HNMO VPS Remote (HVR) — Verify SSH Host Key",
            MessageBoxButtons.YesNo,
            previouslyPinnedFingerprint is not null ? MessageBoxIcon.Warning : MessageBoxIcon.Information,
            MessageBoxDefaultButton.Button2);
        return result == DialogResult.Yes;
    }

    public static string? ShowSecretPrompt(string title, string promptText)
    {
        using var form = new Form
        {
            Text = title,
            AutoScaleMode = AutoScaleMode.Dpi,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(460, 175),
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            StartPosition = FormStartPosition.CenterScreen,
            TopMost = true,
            Padding = new Padding(14),
        };

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 3,
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var label = new Label
        {
            Text = promptText,
            AutoSize = true,
            MaximumSize = new Size(440, 0),
            Margin = new Padding(0, 0, 0, 8),
        };

        var textBox = new TextBox
        {
            Dock = DockStyle.Fill,
            MinimumSize = new Size(420, 0),
            UseSystemPasswordChar = true,
            Margin = new Padding(0, 0, 0, 12),
        };

        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false,
        };
        var cancelButton = MakeActionButton("Cancel", DialogResult.Cancel);
        var okButton = MakeActionButton("OK", DialogResult.OK);
        buttons.Controls.AddRange([cancelButton, okButton]);

        layout.Controls.Add(label, 0, 0);
        layout.Controls.Add(textBox, 0, 1);
        layout.Controls.Add(buttons, 0, 2);

        form.Controls.Add(layout);
        form.AcceptButton = okButton;
        form.CancelButton = cancelButton;

        return form.ShowDialog() == DialogResult.OK ? textBox.Text : null;
    }
}

[SupportedOSPlatform("windows")]
internal sealed class ManageKeysForm : Form
{
    private readonly LocalKeyVault _vault;
    private readonly ListView _listView;

    public ManageKeysForm(LocalKeyVault vault)
    {
        _vault = vault;
        Text = "HNMO VPS Remote (HVR) — Local SSH Keys";
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(760, 440);
        MinimumSize = new Size(640, 360);
        StartPosition = FormStartPosition.CenterScreen;
        Padding = new Padding(12);

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 3,
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var infoLabel = new Label
        {
            Text = "SSH private keys are encrypted at rest with Windows DPAPI (CurrentUser) and never leave your PC.",
            AutoSize = true,
            Dock = DockStyle.Fill,
            Margin = new Padding(0, 0, 0, 10),
        };

        _listView = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            MultiSelect = false,
            GridLines = true,
            Margin = new Padding(0, 0, 0, 10),
        };
        _listView.Columns.Add("Label", 160);
        _listView.Columns.Add("Algorithm", 110);
        _listView.Columns.Add("SHA-256 Fingerprint", 270);
        _listView.Columns.Add("Created (UTC)", 170);

        var buttonPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = true,
            Padding = new Padding(0, 4, 0, 0),
        };

        var closeBtn = TrayDialogs.MakeActionButton("Close", DialogResult.OK);
        var deleteBtn = TrayDialogs.MakeActionButton("Delete Selected");
        var pasteKeyBtn = TrayDialogs.MakeActionButton("Paste Key...");
        var importFileBtn = TrayDialogs.MakeActionButton("Import Key File...");

        deleteBtn.Click += (_, _) => DeleteSelectedKey();
        importFileBtn.Click += (_, _) => ImportFromFile();
        pasteKeyBtn.Click += (_, _) => ImportFromPaste();

        buttonPanel.Controls.AddRange([closeBtn, deleteBtn, pasteKeyBtn, importFileBtn]);
        root.Controls.Add(infoLabel, 0, 0);
        root.Controls.Add(_listView, 0, 1);
        root.Controls.Add(buttonPanel, 0, 2);

        Controls.Add(root);
        AcceptButton = closeBtn;

        RefreshList();
    }

    private void RefreshList()
    {
        _listView.Items.Clear();
        foreach (var key in _vault.ListKeys())
        {
            var item = new ListViewItem(key.Label) { Tag = key.Id };
            item.SubItems.Add(key.Algorithm);
            item.SubItems.Add(key.FingerprintSha256);
            item.SubItems.Add(key.CreatedAt);
            _listView.Items.Add(item);
        }
    }

    private void ImportFromFile()
    {
        using var openDlg = new OpenFileDialog
        {
            Title = "Select OpenSSH or PEM Private Key",
            Filter = "Private Keys (*.pem;*.key;id_*)|*.pem;*.key;id_*|All files (*.*)|*.*",
        };
        if (openDlg.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        try
        {
            var keyContent = File.ReadAllText(openDlg.FileName, Encoding.UTF8);
            var defaultLabel = Path.GetFileNameWithoutExtension(openDlg.FileName);
            ImportWithDialogs(defaultLabel, keyContent);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Failed to read key file: {ex.Message}", "Import Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void ImportFromPaste()
    {
        using var pasteForm = new Form
        {
            Text = "HNMO VPS Remote (HVR) — Paste SSH Private Key",
            AutoScaleMode = AutoScaleMode.Dpi,
            ClientSize = new Size(580, 420),
            MinimumSize = new Size(500, 340),
            StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.Sizable,
            MaximizeBox = false,
            Padding = new Padding(14),
        };

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 4,
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var labelPrompt = new Label { Text = "Key Label:", AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(0, 6, 8, 8) };
        var labelBox = new TextBox { Dock = DockStyle.Fill, Margin = new Padding(0, 0, 0, 8) };
        var passPrompt = new Label { Text = "Passphrase (optional):", AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(0, 6, 8, 8) };
        var passBox = new TextBox { Dock = DockStyle.Fill, UseSystemPasswordChar = true, Margin = new Padding(0, 0, 0, 8) };
        var keyBox = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ScrollBars = ScrollBars.Vertical,
            Font = new Font(FontFamily.GenericMonospace, 9.5f),
            Margin = new Padding(0, 4, 0, 10),
        };

        var btnBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false,
        };
        var cancelBtn = TrayDialogs.MakeActionButton("Cancel", DialogResult.Cancel);
        var okBtn = TrayDialogs.MakeActionButton("Import", DialogResult.OK);
        btnBar.Controls.AddRange([cancelBtn, okBtn]);

        root.Controls.Add(labelPrompt, 0, 0);
        root.Controls.Add(labelBox, 1, 0);
        root.Controls.Add(passPrompt, 0, 1);
        root.Controls.Add(passBox, 1, 1);
        root.SetColumnSpan(keyBox, 2);
        root.Controls.Add(keyBox, 0, 2);
        root.SetColumnSpan(btnBar, 2);
        root.Controls.Add(btnBar, 0, 3);

        pasteForm.Controls.Add(root);
        pasteForm.AcceptButton = okBtn;
        pasteForm.CancelButton = cancelBtn;

        if (pasteForm.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        try
        {
            _vault.ImportKey(labelBox.Text, keyBox.Text, string.IsNullOrEmpty(passBox.Text) ? null : passBox.Text);
            RefreshList();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Key import failed: {ex.Message}", "Import Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void ImportWithDialogs(string defaultLabel, string keyContent)
    {
        var label = PromptPlainText("Key Label", "Enter a display label for this SSH key:", defaultLabel);
        if (string.IsNullOrWhiteSpace(label))
        {
            return;
        }

        var passphrase = TrayDialogs.ShowSecretPrompt("Key Passphrase (Optional)", "Enter key passphrase if encrypted (leave blank if unencrypted):");
        try
        {
            _vault.ImportKey(label, keyContent, string.IsNullOrEmpty(passphrase) ? null : passphrase);
            RefreshList();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Key import failed: {ex.Message}", "Import Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void DeleteSelectedKey()
    {
        if (_listView.SelectedItems.Count == 0 || _listView.SelectedItems[0].Tag is not string id)
        {
            return;
        }

        var label = _listView.SelectedItems[0].Text;
        if (MessageBox.Show(this, $"Delete local SSH key '{label}'?", "Confirm Delete", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes)
        {
            _vault.DeleteKey(id);
            RefreshList();
        }
    }

    private string? PromptPlainText(string title, string promptText, string initialValue)
    {
        using var form = new Form
        {
            Text = title,
            AutoScaleMode = AutoScaleMode.Dpi,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(440, 165),
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            StartPosition = FormStartPosition.CenterParent,
            Padding = new Padding(14),
        };

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 1,
            RowCount = 3,
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        var lbl = new Label { Text = promptText, AutoSize = true, Margin = new Padding(0, 0, 0, 8) };
        var box = new TextBox { Dock = DockStyle.Fill, MinimumSize = new Size(400, 0), Text = initialValue, Margin = new Padding(0, 0, 0, 12) };
        var bar = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, FlowDirection = FlowDirection.RightToLeft, WrapContents = false };
        var cancel = TrayDialogs.MakeActionButton("Cancel", DialogResult.Cancel);
        var ok = TrayDialogs.MakeActionButton("OK", DialogResult.OK);
        bar.Controls.AddRange([cancel, ok]);

        layout.Controls.Add(lbl, 0, 0);
        layout.Controls.Add(box, 0, 1);
        layout.Controls.Add(bar, 0, 2);
        form.Controls.Add(layout);
        form.AcceptButton = ok;
        form.CancelButton = cancel;
        return form.ShowDialog(this) == DialogResult.OK ? box.Text : null;
    }
}

[SupportedOSPlatform("windows")]
internal sealed class PairingSettingsForm : Form
{
    private readonly HelperConfigStore _config;
    private readonly TextBox _tokenBox;
    private readonly TextBox _dashboardBox;
    private readonly TextBox _workspaceBox;
    private readonly TextBox _originsBox;
    private readonly CheckBox _tailscaleOriginsCheck;
    private readonly CheckBox _startWithWindowsCheck;
    private readonly Label _folderAclStatusLabel;
    private bool _tokenVisible;

    public PairingSettingsForm(
        HelperConfigStore config,
        int listeningPort,
        Func<Task<(bool Ok, string Message)>>? onEraseLocalData = null)
    {
        _config = config;
        Text = "HNMO VPS Remote (HVR) — Settings / Cài đặt";
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        MinimumSize = new Size(560, 220);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        Padding = new Padding(16);

        var (dashboardUrl, origins, allowTsOrigins, savedWorkspace) = _config.GetSettingsSnapshot();
        var detectedWorkspace = LocalServerManager.DiscoverWorkspaceRoot(savedWorkspace);

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        var endpointLabel = new Label
        {
            Text = $"Local Helper Bridge: Ready on http://127.0.0.1:{listeningPort} (Auto-paired) / Đã sẵn sàng & tự ghép nối",
            AutoSize = true,
            Font = new Font(Font, FontStyle.Bold),
            Margin = new Padding(0, 0, 0, 10),
        };

        var tokenLbl = new Label
        {
            Text = "Pairing Token (DPAPI-protected at rest):",
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 4),
        };

        var tokenRow = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 2,
            Margin = new Padding(0, 0, 0, 12),
        };
        tokenRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        tokenRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        _tokenBox = new TextBox
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            UseSystemPasswordChar = true,
            Text = _config.GetPairingToken(),
            Anchor = AnchorStyles.Left | AnchorStyles.Right,
            Margin = new Padding(0, 4, 8, 4),
        };

        var tokenBtns = new FlowLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = false,
            Margin = new Padding(0),
        };
        var toggleBtn = TrayDialogs.MakeActionButton("Show");
        var copyBtn = TrayDialogs.MakeActionButton("Copy");
        var rotateBtn = TrayDialogs.MakeActionButton("Rotate");
        toggleBtn.Margin = new Padding(0, 0, 6, 0);
        copyBtn.Margin = new Padding(0, 0, 6, 0);
        rotateBtn.Margin = new Padding(0);

        toggleBtn.Click += (_, _) =>
        {
            _tokenVisible = !_tokenVisible;
            _tokenBox.UseSystemPasswordChar = !_tokenVisible;
            toggleBtn.Text = _tokenVisible ? "Hide" : "Show";
        };
        copyBtn.Click += (_, _) => Clipboard.SetText(_tokenBox.Text);
        rotateBtn.Click += (_, _) =>
        {
            if (MessageBox.Show(this, "Rotate pairing token? Existing browser tabs will need the new token.", "Confirm Rotation", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes)
            {
                _tokenBox.Text = _config.RotatePairingToken();
            }
        };
        tokenBtns.Controls.AddRange([toggleBtn, copyBtn, rotateBtn]);
        tokenRow.Controls.Add(_tokenBox, 0, 0);
        tokenRow.Controls.Add(tokenBtns, 1, 0);

        var dashLbl = new Label
        {
            Text = "Dashboard URL (Local PC default: http://localhost:3410, or your https://*.ts.net VPS):",
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 4),
        };

        var dashRow = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 2,
            Margin = new Padding(0, 0, 0, 12),
        };
        dashRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        dashRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        _dashboardBox = new TextBox
        {
            Dock = DockStyle.Fill,
            Text = dashboardUrl,
            Anchor = AnchorStyles.Left | AnchorStyles.Right,
            Margin = new Padding(0, 4, 8, 4),
        };
        var resetLocalBtn = TrayDialogs.MakeActionButton("Use Local :3410");
        resetLocalBtn.Click += (_, _) => _dashboardBox.Text = HelperConfigStore.DefaultDashboardUrl;
        dashRow.Controls.Add(_dashboardBox, 0, 0);
        dashRow.Controls.Add(resetLocalBtn, 1, 0);

        var workspaceLbl = new Label
        {
            Text = "Local Workspace Folder (optional — auto-launches Control Plane silently without CMD window):",
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 4),
        };

        var workspaceRow = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 2,
            Margin = new Padding(0, 0, 0, 12),
        };
        workspaceRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        workspaceRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        _workspaceBox = new TextBox
        {
            Dock = DockStyle.Fill,
            Text = savedWorkspace ?? detectedWorkspace ?? string.Empty,
            Anchor = AnchorStyles.Left | AnchorStyles.Right,
            Margin = new Padding(0, 4, 8, 4),
        };
        var browseWsBtn = TrayDialogs.MakeActionButton("Browse...");
        browseWsBtn.Click += (_, _) =>
        {
            using var dlg = new FolderBrowserDialog
            {
                Description = "Select folder containing apps/server",
                InitialDirectory = Directory.Exists(_workspaceBox.Text) ? _workspaceBox.Text : AppContext.BaseDirectory,
            };
            if (dlg.ShowDialog(this) == DialogResult.OK)
            {
                _workspaceBox.Text = dlg.SelectedPath;
            }
        };
        workspaceRow.Controls.Add(_workspaceBox, 0, 0);
        workspaceRow.Controls.Add(browseWsBtn, 1, 0);

        var originsLbl = new Label
        {
            Text = "Allowed Browser Origins (one per line):",
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 4),
        };
        _originsBox = new TextBox
        {
            Dock = DockStyle.Fill,
            MinimumSize = new Size(560, 88),
            Multiline = true,
            ScrollBars = ScrollBars.Vertical,
            Text = string.Join("\r\n", origins),
            Margin = new Padding(0, 0, 0, 10),
        };

        _tailscaleOriginsCheck = new CheckBox
        {
            Text = "Allow HTTPS Tailscale MagicDNS origins (https://*.ts.net)",
            AutoSize = true,
            Checked = allowTsOrigins,
            Margin = new Padding(0, 2, 0, 6),
        };

        _startWithWindowsCheck = new CheckBox
        {
            Text = "Launch HNMO VPS Remote (HVR) automatically when Windows starts",
            AutoSize = true,
            Checked = HelperConfigStore.IsStartWithWindowsEnabled(),
            Margin = new Padding(0, 0, 0, 10),
        };

        var aclTitleLbl = new Label
        {
            Text = $"App Data Folder Security ({_config.DataDirectory}):",
            AutoSize = true,
            Margin = new Padding(0, 2, 0, 4),
        };

        var aclRow = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 2,
            Margin = new Padding(0, 0, 0, 12),
        };
        aclRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        aclRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        _folderAclStatusLabel = new Label
        {
            AutoSize = true,
            MaximumSize = new Size(460, 0),
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 6, 8, 6),
        };
        var fixAclBtn = TrayDialogs.MakeActionButton("Fix Permissions / Sửa quyền ACL");
        void RefreshAclBadge()
        {
            var report = _config.AuditDataDirectory();
            if (report.UserOnly && !_config.HasStartupAclWarning)
            {
                _folderAclStatusLabel.Text = "OK: User-only NTFS permissions & owner verified. / Đã khóa quyền chỉ cho user hiện tại.";
                _folderAclStatusLabel.ForeColor = Color.DarkGreen;
            }
            else
            {
                var firstIssue = _config.StartupAclWarningEn
                    ?? (report.Issues.Count > 0 ? report.Issues[0] : report.Summary);
                _folderAclStatusLabel.Text = $"WARNING / CẢNH BÁO: {firstIssue}";
                _folderAclStatusLabel.ForeColor = Color.DarkRed;
            }
        }
        RefreshAclBadge();
        fixAclBtn.Click += (_, _) =>
        {
            var repaired = _config.EnforceUserOnlyDirectoryPermissions();
            RefreshAclBadge();
            if (repaired.UserOnly)
            {
                MessageBox.Show(
                    this,
                    $"User-only folder permissions & owner enforced cleanly.\r\nĐã khôi phục quyền chỉ dành cho user hiện tại trên:\r\n{repaired.DirectoryPath}",
                    "HNMO VPS Remote (HVR) — Folder Permissions / Quyền thư mục",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
            }
            else
            {
                var issueText = _config.StartupAclWarningEn ?? string.Join("\r\n", repaired.Issues);
                MessageBox.Show(
                    this,
                    $"Could not enforce strict user-only permissions:\r\nKhông thể sửa quyền thư mục:\r\n{issueText}",
                    "HNMO VPS Remote (HVR) — Permission Error / Lỗi quyền thư mục",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
            }
        };
        aclRow.Controls.Add(_folderAclStatusLabel, 0, 0);
        aclRow.Controls.Add(fixAclBtn, 1, 0);

        var bottomBar = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            Margin = new Padding(0),
        };
        bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        bottomBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        var eraseLocalBtn = TrayDialogs.MakeActionButton("Erase Local Data... / Xóa dữ liệu...");
        eraseLocalBtn.ForeColor = Color.DarkRed;
        eraseLocalBtn.Margin = new Padding(0);
        eraseLocalBtn.Visible = onEraseLocalData is not null;
        eraseLocalBtn.Click += async (_, _) =>
        {
            if (onEraseLocalData is null) return;
            var confirm = MessageBox.Show(
                this,
                "EN: Erase ALL local HVR data (HVR-Remote, WebView2 profile, legacy dktx-helper, local Control Plane DB & master.key, SSH keys, known hosts, pairing token)?\r\n" +
                "VI: XÓA TOÀN BỘ dữ liệu HVR cục bộ (gồm HVR-Remote, hồ sơ WebView2, thư mục cũ dktx-helper, DB & master.key local, khóa SSH, known hosts, pairing token)?\r\n\r\n" +
                $"Folders / Thư mục:\r\n• {_config.DataDirectory}\r\n• {_config.ManagedWebViewDataDirectory}\r\n• {_config.ManagedServerDataDirectory}\r\n• {_config.LegacyDataDirectory}\r\n\r\n" +
                "EN: Your Oracle Cloud resources & remote 24/7 VPS are NOT touched.\r\n" +
                "VI: Tài nguyên Oracle Cloud và VPS 24/7 từ xa KHÔNG bị ảnh hưởng.",
                "HNMO VPS Remote (HVR) — Erase Local Data / Xóa dữ liệu cục bộ",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes) return;

            eraseLocalBtn.Enabled = false;
            (bool Ok, string Message) res;
            try
            {
                res = await onEraseLocalData();
            }
            catch (Exception ex)
            {
                res = (false, $"Erase failed / Xóa dữ liệu thất bại: {ex.Message}");
            }
            finally
            {
                if (!IsDisposed)
                {
                    eraseLocalBtn.Enabled = true;
                }
            }

            if (IsDisposed) return;
            MessageBox.Show(
                this,
                res.Message,
                res.Ok
                    ? "Local Data Erased / Đã xóa dữ liệu cục bộ"
                    : "Erase Failed / Xóa dữ liệu thất bại",
                MessageBoxButtons.OK,
                res.Ok ? MessageBoxIcon.Information : MessageBoxIcon.Error);
            if (res.Ok)
            {
                Close();
            }
        };

        var rightBtns = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false,
            Margin = new Padding(0),
        };
        var closeBtn = TrayDialogs.MakeActionButton("Close", DialogResult.Cancel);
        var saveBtn = TrayDialogs.MakeActionButton("Save Settings");

        saveBtn.Click += (_, _) =>
        {
            try
            {
                var lines = _originsBox.Text.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries);
                _config.UpdateOriginAndDashboardSettings(
                    _dashboardBox.Text,
                    lines,
                    _tailscaleOriginsCheck.Checked,
                    _workspaceBox.Text);
                HelperConfigStore.SetStartWithWindowsEnabled(_startWithWindowsCheck.Checked);
                DialogResult = DialogResult.OK;
                Close();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "Invalid Settings", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        };

        var advancedPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            Visible = false,
            Margin = new Padding(0, 8, 0, 8),
        };
        advancedPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        advancedPanel.Controls.Add(tokenLbl);
        advancedPanel.Controls.Add(tokenRow);
        advancedPanel.Controls.Add(workspaceLbl);
        advancedPanel.Controls.Add(workspaceRow);
        advancedPanel.Controls.Add(originsLbl);
        advancedPanel.Controls.Add(_originsBox);
        advancedPanel.Controls.Add(_tailscaleOriginsCheck);
        advancedPanel.Controls.Add(aclTitleLbl);
        advancedPanel.Controls.Add(aclRow);
        advancedPanel.Controls.Add(eraseLocalBtn);

        var toggleAdvancedBtn = TrayDialogs.MakeActionButton("Advanced Settings ▾ / Cài đặt nâng cao ▾");
        toggleAdvancedBtn.Margin = new Padding(0);
        toggleAdvancedBtn.Click += (_, _) =>
        {
            advancedPanel.Visible = !advancedPanel.Visible;
            toggleAdvancedBtn.Text = advancedPanel.Visible
                ? "Hide Advanced Settings ▴ / Ẩn cài đặt nâng cao ▴"
                : "Advanced Settings ▾ / Cài đặt nâng cao ▾";
        };

        rightBtns.Controls.AddRange([closeBtn, saveBtn]);
        bottomBar.Controls.Add(toggleAdvancedBtn, 0, 0);
        bottomBar.Controls.Add(rightBtns, 1, 0);

        root.Controls.Add(endpointLabel);
        root.Controls.Add(dashLbl);
        root.Controls.Add(dashRow);
        root.Controls.Add(_startWithWindowsCheck);
        root.Controls.Add(advancedPanel);
        root.Controls.Add(bottomBar);

        Controls.Add(root);
        AcceptButton = saveBtn;
        CancelButton = closeBtn;
    }
}
