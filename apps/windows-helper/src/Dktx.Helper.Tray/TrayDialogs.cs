using System.Runtime.Versioning;
using System.Text;
using Dktx.Helper.Core;

namespace Dktx.Helper.Tray;

[SupportedOSPlatform("windows")]
internal static class TrayDialogs
{
    public static bool ShowConsentPrompt(HelperConsentRequest request)
    {
        var actionLabel = request.Kind == HelperConsentKind.Rdp ? "Remote Desktop (mstsc.exe)" : "SSH Terminal Session";
        var message = new StringBuilder()
            .AppendLine($"Allow {actionLabel}?")
            .AppendLine()
            .AppendLine($"Target: {request.DisplayName}")
            .AppendLine($"Address: {request.Host}:{request.Port}")
            .AppendLine($"Username: {request.Username}")
            .AppendLine($"Request Origin: {request.Origin}")
            .AppendLine()
            .Append("Only approve connections you initiated from your dktx dashboard.")
            .ToString();

        var result = MessageBox.Show(
            message,
            "dktx Helper — Connection Consent",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question,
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
            "dktx Helper — Verify SSH Host Key",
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
            Width = 420,
            Height = 180,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            StartPosition = FormStartPosition.CenterScreen,
            TopMost = true,
        };

        var label = new Label
        {
            Text = promptText,
            Left = 14,
            Top = 14,
            Width = 376,
            Height = 36,
        };

        var textBox = new TextBox
        {
            Left = 14,
            Top = 54,
            Width = 376,
            UseSystemPasswordChar = true,
        };

        var okButton = new Button
        {
            Text = "OK",
            Left = 228,
            Top = 94,
            Width = 76,
            DialogResult = DialogResult.OK,
        };

        var cancelButton = new Button
        {
            Text = "Cancel",
            Left = 314,
            Top = 94,
            Width = 76,
            DialogResult = DialogResult.Cancel,
        };

        form.Controls.AddRange([label, textBox, okButton, cancelButton]);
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
        Text = "dktx Helper — Local SSH Keys";
        Width = 720;
        Height = 420;
        MinimumSize = new Size(600, 320);
        StartPosition = FormStartPosition.CenterScreen;

        var infoLabel = new Label
        {
            Text = "SSH private keys are encrypted at rest with Windows DPAPI (CurrentUser) and are never exported.",
            Dock = DockStyle.Top,
            Height = 28,
            Padding = new Padding(10, 8, 10, 0),
        };

        _listView = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            MultiSelect = false,
            GridLines = true,
        };
        _listView.Columns.Add("Label", 160);
        _listView.Columns.Add("Algorithm", 110);
        _listView.Columns.Add("SHA-256 Fingerprint", 250);
        _listView.Columns.Add("Created (UTC)", 160);

        var buttonPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            Height = 48,
            FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(10, 8, 10, 8),
        };

        var closeBtn = new Button { Text = "Close", Width = 90, DialogResult = DialogResult.OK };
        var deleteBtn = new Button { Text = "Delete Selected", Width = 120 };
        var importFileBtn = new Button { Text = "Import Key File...", Width = 130 };
        var pasteKeyBtn = new Button { Text = "Paste Key...", Width = 110 };

        deleteBtn.Click += (_, _) => DeleteSelectedKey();
        importFileBtn.Click += (_, _) => ImportFromFile();
        pasteKeyBtn.Click += (_, _) => ImportFromPaste();

        buttonPanel.Controls.AddRange([closeBtn, deleteBtn, pasteKeyBtn, importFileBtn]);
        Controls.AddRange([_listView, buttonPanel, infoLabel]);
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
            Text = "Paste SSH Private Key",
            Width = 540,
            Height = 380,
            StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
        };

        var labelPrompt = new Label { Text = "Key Label:", Left = 12, Top = 12, Width = 80 };
        var labelBox = new TextBox { Left = 98, Top = 9, Width = 414 };
        var passPrompt = new Label { Text = "Passphrase (optional):", Left = 12, Top = 44, Width = 140 };
        var passBox = new TextBox { Left = 158, Top = 41, Width = 354, UseSystemPasswordChar = true };
        var keyBox = new TextBox
        {
            Left = 12,
            Top = 76,
            Width = 500,
            Height = 210,
            Multiline = true,
            ScrollBars = ScrollBars.Vertical,
            Font = new Font(FontFamily.GenericMonospace, 9f),
        };
        var okBtn = new Button { Text = "Import", Left = 342, Top = 298, Width = 80, DialogResult = DialogResult.OK };
        var cancelBtn = new Button { Text = "Cancel", Left = 432, Top = 298, Width = 80, DialogResult = DialogResult.Cancel };

        pasteForm.Controls.AddRange([labelPrompt, labelBox, passPrompt, passBox, keyBox, okBtn, cancelBtn]);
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
            Width = 400,
            Height = 165,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            StartPosition = FormStartPosition.CenterParent,
        };
        var lbl = new Label { Text = promptText, Left = 12, Top = 12, Width = 360 };
        var box = new TextBox { Left = 12, Top = 40, Width = 360, Text = initialValue };
        var ok = new Button { Text = "OK", Left = 206, Top = 78, Width = 78, DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", Left = 294, Top = 78, Width = 78, DialogResult = DialogResult.Cancel };
        form.Controls.AddRange([lbl, box, ok, cancel]);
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
    private readonly TextBox _originsBox;
    private readonly CheckBox _tailscaleOriginsCheck;
    private bool _tokenVisible;

    public PairingSettingsForm(HelperConfigStore config, int listeningPort)
    {
        _config = config;
        Text = "dktx Helper — Pairing Token & Origins";
        Width = 560;
        Height = 430;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;

        var endpointLabel = new Label
        {
            Text = $"Local Loopback Bridge: http://127.0.0.1:{listeningPort}",
            Left = 14,
            Top = 14,
            Width = 516,
            Font = new Font(Font, FontStyle.Bold),
        };

        var tokenLbl = new Label { Text = "Pairing Token (DPAPI-protected at rest):", Left = 14, Top = 48, Width = 516 };
        _tokenBox = new TextBox
        {
            Left = 14,
            Top = 72,
            Width = 300,
            ReadOnly = true,
            UseSystemPasswordChar = true,
            Text = _config.GetPairingToken(),
        };

        var toggleBtn = new Button { Text = "Show", Left = 322, Top = 70, Width = 62 };
        var copyBtn = new Button { Text = "Copy", Left = 390, Top = 70, Width = 64 };
        var rotateBtn = new Button { Text = "Rotate", Left = 460, Top = 70, Width = 70 };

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

        var (dashboardUrl, origins, allowTsOrigins) = _config.GetSettingsSnapshot();

        var dashLbl = new Label { Text = "Dashboard URL (for Open Dashboard):", Left = 14, Top = 114, Width = 516 };
        _dashboardBox = new TextBox { Left = 14, Top = 138, Width = 516, Text = dashboardUrl };

        var originsLbl = new Label
        {
            Text = "Allowed Browser Origins (one per line, plus localhost/127.0.0.1 loopback):",
            Left = 14,
            Top = 176,
            Width = 516,
        };
        _originsBox = new TextBox
        {
            Left = 14,
            Top = 200,
            Width = 516,
            Height = 100,
            Multiline = true,
            ScrollBars = ScrollBars.Vertical,
            Text = string.Join("\r\n", origins),
        };

        _tailscaleOriginsCheck = new CheckBox
        {
            Text = "Allow HTTPS Tailscale MagicDNS origins (https://*.ts.net)",
            Left = 14,
            Top = 310,
            Width = 516,
            Checked = allowTsOrigins,
        };

        var saveBtn = new Button { Text = "Save", Left = 362, Top = 346, Width = 80 };
        var closeBtn = new Button { Text = "Close", Left = 450, Top = 346, Width = 80, DialogResult = DialogResult.Cancel };

        saveBtn.Click += (_, _) =>
        {
            try
            {
                var lines = _originsBox.Text.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries);
                _config.UpdateOriginAndDashboardSettings(_dashboardBox.Text, lines, _tailscaleOriginsCheck.Checked);
                DialogResult = DialogResult.OK;
                Close();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "Invalid Settings", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        };

        Controls.AddRange([
            endpointLabel, tokenLbl, _tokenBox, toggleBtn, copyBtn, rotateBtn,
            dashLbl, _dashboardBox, originsLbl, _originsBox, _tailscaleOriginsCheck,
            saveBtn, closeBtn,
        ]);
        CancelButton = closeBtn;
    }
}
