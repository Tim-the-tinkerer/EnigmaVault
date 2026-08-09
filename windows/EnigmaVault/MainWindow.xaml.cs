using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using EnigmaVault.Core;
using Microsoft.Win32;

namespace EnigmaVault;

public partial class MainWindow : Window
{
    private EnigmaConfiguration _configuration = EnigmaConfiguration.Alpha36Default();
    private string? _selectedInputPath;
    private string? _selectedFolderPath;
    private bool _dropHighlightActive;
    private int _dragEnterCount;
    private bool _suppressMachineFieldEvents;
    private bool _operationInProgress;
    private OperationCancellation? _activeCancellation;

    private sealed record FolderEncryptResult(
        byte[]? Container,
        string SuggestedName,
        int FileCount,
        bool Secure,
        bool Streaming);

    public MainWindow()
    {
        InitializeComponent();
        Loaded += (_, _) =>
        {
            RefreshMachineFields();
            RunSelfTest();
            ProcessPendingFiles(App.PendingOpenFiles);
            App.PendingOpenFiles.Clear();
        };

        KeyDown += MainWindow_KeyDown;
        UpdateModeVisibility();
    }

    private int SelectedKeylessFormatVersion() => KeylessFormatCombo.SelectedIndex switch
    {
        1 => 2,
        2 => 1,
        _ => 3
    };

    private bool UsesAlpha36Suite() => CipherSuiteCombo.SelectedIndex == 1;

    private bool UsesAsciiSuite() => CipherSuiteCombo.SelectedIndex == 2;

    private EnigmaCipherSuite SelectedCipherSuite() =>
        CipherSuiteCombo.SelectedIndex switch
        {
            1 => EnigmaCipherSuite.Alpha36,
            2 => EnigmaCipherSuite.Ascii,
            _ => EnigmaCipherSuite.Classic
        };

    private bool KeylessEncryptFilenamePreference()
    {
        // Legacy v1/v2 only apply to Classic; Alpha-36 / ASCII-94 always use the checkbox.
        if (SelectedCipherSuite() != EnigmaCipherSuite.Classic)
            return EncryptNamesCheck.IsChecked == true;
        return SelectedKeylessFormatVersion() switch
        {
            1 => false,
            2 => true,
            _ => EncryptNamesCheck.IsChecked == true
        };
    }

    private bool IsSecureMode => ModeSecureRadio?.IsChecked == true;

    private void AppMode_Changed(object sender, RoutedEventArgs e)
    {
        // Radio Checked can fire during InitializeComponent before the tree is ready.
        if (!IsLoaded && MachinePanel is null)
            return;
        UpdateModeVisibility();
        if (IsLoaded)
        {
            SetStatus(IsSecureMode
                ? "Secure mode: Argon2id + AES-256-GCM (no Enigma). Enter a password to encrypt."
                : "Classic Enigma mode: historical cipher (not secure). Machine Settings apply.");
        }
    }

    /// <summary>
    /// Classic shows Machine Settings and keyless options; Secure shows the password
    /// row and hides classic-only controls. Mode is explicit — not inferred from password text.
    /// </summary>
    private void UpdateModeVisibility()
    {
        // Panels are created mid-InitializeComponent; the Classic radio's Checked can
        // fire before named fields exist — bail until the tree is ready.
        if (MachinePanel is null
            || PasswordField is null
            || PasswordRow is null
            || OptionsTitleLabel is null
            || ModeHintLabel is null
            || OptionsHintLabel is null)
            return;

        bool secure = IsSecureMode;

        MachinePanel.Visibility = secure ? Visibility.Collapsed : Visibility.Visible;
        PasswordRow.Visibility = secure ? Visibility.Visible : Visibility.Collapsed;

        if (!secure)
            PasswordField.Clear();

        OptionsTitleLabel.Text = secure ? "SECURE" : "OPTIONS";
        ModeHintLabel.Text = secure
            ? "Secure mode: Argon2id + AES-256-GCM. Machine Settings are not used."
            : "Classic Enigma: historical cipher (not secure). Machine Settings apply below.";
        OptionsHintLabel.Text = secure
            ? "Password is required. AES-256-GCM under an Argon2id-derived key; Enclave-compatible."
            : "Hide or reveal the original basename inside the archive (Classic keyless / secure filename privacy).";

        UpdateFilenameOptionsUI();

        if (secure && IsLoaded)
            Dispatcher.BeginInvoke(() => PasswordField.Focus(), System.Windows.Threading.DispatcherPriority.Input);
    }

    private void UpdateFilenameOptionsUI()
    {
        // Named controls are wired mid-InitializeComponent; Checked/SelectionChanged can fire
        // before later fields (e.g. KeylessFormatCombo) exist — skip until the tree is ready.
        if (PasswordField is null
            || CipherSuiteCombo is null
            || KeylessFormatRow is null
            || KeylessFormatCombo is null
            || EncryptNamesCheck is null)
            return;

        var secure = IsSecureMode;
        // Legacy v1/v2 selector is Classic-only (not Alpha-36 or ASCII-94).
        var classic = SelectedCipherSuite() == EnigmaCipherSuite.Classic;
        KeylessFormatRow.Visibility = secure || !classic ? Visibility.Collapsed : Visibility.Visible;

        if (secure)
        {
            EncryptNamesCheck.IsEnabled = true;
            return;
        }

        if (!classic)
        {
            EncryptNamesCheck.IsEnabled = true;
            return;
        }

        switch (SelectedKeylessFormatVersion())
        {
            case 1:
                EncryptNamesCheck.IsChecked = false;
                EncryptNamesCheck.IsEnabled = false;
                break;
            case 2:
                EncryptNamesCheck.IsChecked = true;
                EncryptNamesCheck.IsEnabled = false;
                break;
            default:
                EncryptNamesCheck.IsEnabled = true;
                break;
        }
    }

    private void SetAppMode(bool secure)
    {
        if (secure)
            ModeSecureRadio.IsChecked = true;
        else
            ModeClassicRadio.IsChecked = true;
        // Checked handler runs UpdateModeVisibility.
    }

    private void CipherSuiteChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || _suppressMachineFieldEvents)
            return;
        var mode = ModeM3Radio.IsChecked == true ? EnigmaMode.M3 : EnigmaMode.M4;
        _configuration = SelectedCipherSuite() switch
        {
            EnigmaCipherSuite.Ascii => EnigmaConfiguration.Ascii94Default(mode),
            EnigmaCipherSuite.Alpha36 => EnigmaConfiguration.Alpha36Default(mode),
            _ => EnigmaConfiguration.Default(mode)
        };
        RefreshMachineFields();
        UpdateFilenameOptionsUI();
        SetStatus(SelectedCipherSuite() switch
        {
            EnigmaCipherSuite.Ascii => "Switched to ASCII-94 (v16–v18 keyless).",
            EnigmaCipherSuite.Alpha36 => "Switched to Alpha-36 (v10–v12 keyless).",
            _ => "Switched to classic Enigma."
        });
    }

    private void PasswordField_PasswordChanged(object sender, RoutedEventArgs e)
    {
        // Password no longer selects mode; reserved for future live feedback if needed.
    }

    /// <summary>Returns null and sets status when Secure mode has no password.</summary>
    private string? RequireSecurePassword()
    {
        var password = PasswordField.Password;
        if (string.IsNullOrWhiteSpace(password))
        {
            SetStatus("Secure mode requires a password. Enter one in the Password field.", isError: true);
            PasswordField.Focus();
            return null;
        }
        return password;
    }

    private void FilenameOptions_Changed(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded)
            return;
        UpdateFilenameOptionsUI();
    }

    public void OpenFiles(IEnumerable<string> paths)
    {
        var pathList = paths.ToList();
        var archives = pathList
            .Where(path => string.Equals(Path.GetExtension(path), $".{EnigmaVaultFile.FileExtension}", StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (archives.Count > 1)
        {
            PerformOpenArchive(archives[0]);
            SetStatus($"Opened {Path.GetFileName(archives[0])}. {archives.Count - 1} additional archive(s) ignored.");
            return;
        }

        if (archives.Count == 1)
        {
            PerformOpenArchive(archives[0]);
            return;
        }

        foreach (var path in pathList)
        {
            if (Directory.Exists(path))
                SelectSourceFolder(path);
            else
                SelectSourceFile(path);
        }
    }

    private void MainWindow_KeyDown(object sender, KeyEventArgs e)
    {
        if (Keyboard.Modifiers != ModifierKeys.Control)
            return;

        switch (e.Key)
        {
            case Key.O:
                ChooseInputFile_Click(sender, e);
                e.Handled = true;
                break;
            case Key.E:
                EncryptFile_Click(sender, e);
                e.Handled = true;
                break;
            case Key.D:
                DecryptFile_Click(sender, e);
                e.Handled = true;
                break;
        }
    }

    private void DropTarget_PreviewDragEnter(object sender, DragEventArgs e)
    {
        if (!HasFileDrop(e))
        {
            e.Effects = DragDropEffects.None;
            return;
        }

        _dragEnterCount++;
        e.Effects = DragDropEffects.Copy;
        SetDropHighlight(true);
        e.Handled = true;
    }

    private void DropTarget_PreviewDragOver(object sender, DragEventArgs e)
    {
        e.Effects = HasFileDrop(e) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private void DropTarget_PreviewDragLeave(object sender, DragEventArgs e)
    {
        _dragEnterCount = Math.Max(0, _dragEnterCount - 1);
        if (_dragEnterCount == 0)
            SetDropHighlight(false);
    }

    private void DropTarget_PreviewDrop(object sender, DragEventArgs e)
    {
        _dragEnterCount = 0;
        SetDropHighlight(false);

        if (!TryGetDroppedFiles(e, out var files))
            return;

        OpenFiles(files);
        e.Handled = true;
    }

    private static bool HasFileDrop(DragEventArgs e) =>
        e.Data is not null && e.Data.GetDataPresent(DataFormats.FileDrop, autoConvert: true);

    private static bool TryGetDroppedFiles(DragEventArgs e, out string[] files)
    {
        files = [];
        if (e.Data is null || !e.Data.GetDataPresent(DataFormats.FileDrop, autoConvert: true))
            return false;

        if (e.Data.GetData(DataFormats.FileDrop, autoConvert: true) is not string[] paths || paths.Length == 0)
            return false;

        files = paths;
        return true;
    }

    private void SetDropHighlight(bool active)
    {
        if (_dropHighlightActive == active)
            return;

        _dropHighlightActive = active;
        DropHighlightBorder.BorderThickness = active ? new Thickness(2) : new Thickness(0);
    }

    private void RefreshMachineFields()
    {
        _suppressMachineFieldEvents = true;
        try
        {
            RotorsField.Text = string.Join("-", _configuration.RotorNames);
            RingsField.Text = _configuration.Rings;
            PositionsField.Text = _configuration.Positions;
            PlugsField.Text = string.Join(" ", _configuration.PlugPairs);
            ModeM3Radio.IsChecked = _configuration.Mode == EnigmaMode.M3;
            ModeM4Radio.IsChecked = _configuration.Mode == EnigmaMode.M4;
            CipherSuiteCombo.SelectedIndex = _configuration.ResolvedCipherSuite switch
            {
                EnigmaCipherSuite.Alpha36 => 1,
                EnigmaCipherSuite.Ascii => 2,
                _ => 0
            };
            UpdateReflectorPopupSelection();
            UpdateFilenameOptionsUI();
        }
        finally
        {
            _suppressMachineFieldEvents = false;
        }
    }

    private void UpdateReflectorPopupSelection()
    {
        ReflectorCombo.SelectedIndex = _configuration.Reflector switch
        {
            "C" => 1,
            "B-Thin" => 2,
            "C-Thin" => 3,
            _ => 0
        };
    }

    private string ReflectorValueFromPopup() => ReflectorCombo.SelectedIndex switch
    {
        1 => "C",
        2 => "B-Thin",
        3 => "C-Thin",
        _ => "B"
    };

    private EnigmaConfiguration CurrentConfigurationFromUI()
    {
        var rotorNames = RotorsField.Text
            .Split(['-', ' ', ','], StringSplitOptions.RemoveEmptyEntries)
            .Select(EnigmaValidation.NormalizeRotorName)
            .Where(name => name.Length > 0)
            .ToList();

        var suite = SelectedCipherSuite();
        var plugPairs = EnigmaValidation.ParsePlugPairTokens(PlugsField.Text, suite);
        var mode = ModeM3Radio.IsChecked == true ? EnigmaMode.M3 : EnigmaMode.M4;

        return new EnigmaConfiguration
        {
            CipherSuite = suite == EnigmaCipherSuite.Classic ? null : suite,
            Mode = mode,
            RotorNames = rotorNames,
            Reflector = ReflectorValueFromPopup(),
            Rings = RingsField.Text,
            Positions = PositionsField.Text,
            PlugPairs = plugPairs
        }.Validated();
    }

    private void RunSelfTest()
    {
        if (EnigmaSelfTest.Run())
        {
            SelfTestLabel.Text = "Self-test passed: AAAAA → BDZGO";
            SelfTestLabel.Foreground = (Brush)FindResource("AccentBrush");
        }
        else
        {
            SelfTestLabel.Text = "Self-test failed — machine implementation may be incorrect.";
            SelfTestLabel.Foreground = Brushes.IndianRed;
        }
    }

    private void SetStatus(string text, bool isError = false)
    {
        StatusLabel.Text = text;
        StatusLabel.Foreground = isError
            ? Brushes.IndianRed
            : (Brush)FindResource("TextBrush");
    }

    private void SetOperationInProgress(bool busy)
    {
        _operationInProgress = busy;
        ActionPanel.IsEnabled = !busy;
        Cursor = busy ? Cursors.Wait : null;
        if (busy)
            StopButton.IsEnabled = true;
        else
        {
            _activeCancellation = null;
            StopButton.IsEnabled = false;
            ClearProgressBar();
        }
    }

    private OperationCancellation BeginOperation()
    {
        var cancellation = new OperationCancellation();
        _activeCancellation = cancellation;
        SetOperationInProgress(true);
        return cancellation;
    }

    private void StopOperation_Click(object sender, RoutedEventArgs e)
    {
        _activeCancellation?.Cancel();
        StopButton.IsEnabled = false;
        SetStatus("Stopping…");
    }

    private static string BackgroundErrorMessage(Exception ex) =>
        ex is OperationCanceledException ? "Operation cancelled." : ex.Message;

    private static void RemovePartialOutput(string? path)
    {
        if (!string.IsNullOrEmpty(path) && File.Exists(path))
            File.Delete(path);
    }

    private void HandleExtractFailure(Exception ex, string destination)
    {
        if (Directory.Exists(destination) && ex is not PartialExtractionException)
            Directory.Delete(destination, recursive: true);
        SetStatus(BackgroundErrorMessage(ex), isError: ex is not OperationCanceledException);
    }

    private void ClearProgressBar()
    {
        OperationProgressBar.Visibility = Visibility.Collapsed;
        OperationProgressBar.IsIndeterminate = false;
        OperationProgressBar.Value = 0;
    }

    private void SetIndeterminateProgress(string message)
    {
        SetStatus(message);
        OperationProgressBar.Visibility = Visibility.Visible;
        OperationProgressBar.IsIndeterminate = true;
    }

    private void SetFileProgress(string verb, int current, int total, string path)
    {
        var pct = total > 0 ? current * 100.0 / total : 0;
        SetStatus($"{verb} {current}/{total}: {path}");
        OperationProgressBar.Visibility = Visibility.Visible;
        OperationProgressBar.IsIndeterminate = false;
        OperationProgressBar.Value = pct;
    }

    private void SetByteProgress(string verb, long completed, long total)
    {
        var pct = total > 0 ? completed * 100.0 / total : 0;
        SetStatus($"{verb}… {(int)pct}%");
        OperationProgressBar.Visibility = Visibility.Visible;
        OperationProgressBar.IsIndeterminate = false;
        OperationProgressBar.Value = pct;
    }

    private ByteProgressHandler MakeByteProgressHandler(string verb) =>
        (completed, total) => Dispatcher.BeginInvoke(() => SetByteProgress(verb, completed, total));

    private ContainerProgressHandler MakeContainerProgressHandler(string verb) =>
        (current, total, path) => Dispatcher.BeginInvoke(() => SetFileProgress(verb, current, total, path));

    private void ReportProgress(string verb, int current, int total, string path) =>
        SetFileProgress(verb, current, total, path);

    private void ShowDescription_Click(object sender, RoutedEventArgs e)
    {
        var window = new DescriptionWindow { Owner = this };
        window.ShowDialog();
    }

    private void About_Click(object sender, RoutedEventArgs e)
    {
        MessageBox.Show(
            "A standalone Windows file encryption utility built around the historically accurate Enigma cipher.\n\n" +
            "Two modes, chosen with the Mode selector: Classic Enigma (educational, not secure), or Secure — modern Argon2id + AES-256-GCM (no Enigma) of files and folders.\n\n" +
            "Cross-platform with the macOS build: classic keyless formats, modern secure ENCLAVE1 archives (Enclave-compatible), legacy secure decrypt, drag-and-drop, and filename privacy.\n\n" +
            $"Version {AppInfo.Version} (build {AppInfo.Build})\n" +
            "Built for Windows x64\n\n" +
            "Keyless mode is a historical toy. Secure mode is real, but unaudited — see How It Works for the honest details.",
            "EnigmaVault",
            MessageBoxButton.OK,
            MessageBoxImage.Information);
    }

    private void Exit_Click(object sender, RoutedEventArgs e) => Close();

    private void ModeChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || _suppressMachineFieldEvents)
            return;

        var mode = ModeM3Radio.IsChecked == true ? EnigmaMode.M3 : EnigmaMode.M4;
        _configuration = SelectedCipherSuite() switch
        {
            EnigmaCipherSuite.Ascii => EnigmaConfiguration.Ascii94Default(mode),
            EnigmaCipherSuite.Alpha36 => EnigmaConfiguration.Alpha36Default(mode),
            _ => EnigmaConfiguration.Default(mode)
        };
        RefreshMachineFields();
        UpdateReflectorPopupForMode(mode);
        SetStatus($"Switched to {mode.ToString().ToUpperInvariant()} mode.");
    }

    private void UpdateReflectorPopupForMode(EnigmaMode mode)
    {
        if (mode == EnigmaMode.M4 && (_configuration.Reflector is "B" or "C"))
            _configuration.Reflector = "B-Thin";
        else if (mode == EnigmaMode.M3 && _configuration.Reflector is "B-Thin" or "C-Thin")
            _configuration.Reflector = "B";

        _suppressMachineFieldEvents = true;
        try
        {
            UpdateReflectorPopupSelection();
        }
        finally
        {
            _suppressMachineFieldEvents = false;
        }
    }

    private void ReflectorChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded || _suppressMachineFieldEvents)
            return;

        _configuration.Reflector = ReflectorValueFromPopup();
    }

    private void ApplyWikiTestVector_Click(object sender, RoutedEventArgs e)
    {
        if (UsesAsciiSuite())
        {
            _configuration = EnigmaConfiguration.Ascii94Default(EnigmaMode.M3);
            RefreshMachineFields();
            SetStatus("Loaded ASCII-94 test vector (I-II-III, !!!, UKW-B).");
            return;
        }
        if (UsesAlpha36Suite())
        {
            _configuration = EnigmaConfiguration.Alpha36Default(EnigmaMode.M3);
            RefreshMachineFields();
            SetStatus("Loaded Alpha-36 test vector (I-II-III, 000, UKW-B).");
            return;
        }

        _configuration = new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "II", "III"],
            Reflector = "B",
            Rings = "AAA",
            Positions = "AAA",
            PlugPairs = []
        };
        RefreshMachineFields();
        SetStatus("Loaded canonical wiki test vector (I-II-III, AAA, UKW-B).");
    }

    private void RandomizePositions_Click(object sender, RoutedEventArgs e)
    {
        var mode = ModeM3Radio.IsChecked == true ? EnigmaMode.M3 : EnigmaMode.M4;
        var count = mode == EnigmaMode.M3 ? 3 : 4;
        var random = Random.Shared;
        if (UsesAsciiSuite())
        {
            PositionsField.Text = string.Concat(
                Enumerable.Range(0, count).Select(_ => Ascii94Letters.IndexToChar(random.Next(Ascii94Letters.AlphabetSize))));
        }
        else if (UsesAlpha36Suite())
        {
            PositionsField.Text = string.Concat(
                Enumerable.Range(0, count).Select(_ => Alpha36Letters.IndexToChar(random.Next(36))));
        }
        else
        {
            PositionsField.Text = string.Concat(
                Enumerable.Range(0, count).Select(_ => (char)('A' + random.Next(26))));
        }
        SetStatus("Randomized starting positions.");
    }

    private void SelectSourceFile(string path)
    {
        if (!File.Exists(path) || !ReadableFile.CanRead(path))
        {
            SetStatus($"Cannot read file: {Path.GetFileName(path)}.", isError: true);
            return;
        }

        _selectedFolderPath = null;
        _selectedInputPath = path;
        InputPathField.Text = path;
        InputPathField.Foreground = (Brush)FindResource("TextBrush");
        SetStatus($"Selected {Path.GetFileName(path)}.");
    }

    private void SelectSourceFolder(string path)
    {
        if (!Directory.Exists(path))
        {
            SetStatus($"Cannot read folder: {Path.GetFileName(path)}.", isError: true);
            return;
        }

        _selectedInputPath = null;
        _selectedFolderPath = Path.GetFullPath(path);
        InputPathField.Text = _selectedFolderPath;
        InputPathField.Foreground = (Brush)FindResource("TextBrush");
        SetStatus($"Selected folder {Path.GetFileName(path)}.");
    }

    private void ChooseInputFile_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Choose a file to encrypt.",
            CheckFileExists = true
        };

        if (dialog.ShowDialog(this) == true)
            SelectSourceFile(dialog.FileName);
    }

    private void ChooseInputFolder_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog
        {
            Title = "Choose a folder to encrypt as a container."
        };

        if (dialog.ShowDialog(this) == true)
            SelectSourceFolder(dialog.FolderName);
    }

    private void ClearSelection_Click(object sender, RoutedEventArgs e)
    {
        _selectedInputPath = null;
        _selectedFolderPath = null;
        InputPathField.Text = "No file selected";
        InputPathField.Foreground = (Brush)FindResource("MutedBrush");
        SetStatus("Selection cleared.");
    }

    private async void EncryptFile_Click(object sender, RoutedEventArgs e)
    {
        if (_operationInProgress)
            return;

        try
        {
            if (string.IsNullOrWhiteSpace(_selectedInputPath))
                throw new EnigmaFileCodecException("No file was selected to process.");

            if (!ReadableFile.CanRead(_selectedInputPath))
                throw new EnigmaFileCodecException($"Cannot read file: {Path.GetFileName(_selectedInputPath)}.");

            var inputPath = _selectedInputPath;
            var secure = IsSecureMode;
            string? password = null;
            if (secure)
            {
                password = RequireSecurePassword();
                if (password is null)
                    return;
            }
            var hideName = EncryptNamesCheck.IsChecked == true;
            var keylessFormat = SelectedKeylessFormatVersion();
            var keylessEncryptFilename = KeylessEncryptFilenamePreference();
            var alpha36 = UsesAlpha36Suite();
            var cipherSuite = SelectedCipherSuite();
            var config = secure ? null : CurrentConfigurationFromUI();
            var sourceBytes = checked((int)new FileInfo(inputPath).Length);
            var useStreaming = sourceBytes >= EnigmaValidation.MaxPayloadBytes;

            if (useStreaming)
            {
                var saveDialog = new SaveFileDialog
                {
                    Title = secure
                        ? (alpha36
                            ? "Save the large-file secure archive (v15 hybrid streaming format)."
                            : "Save the large-file secure archive (v8 hybrid streaming format).")
                        : $"Save the large-file keyless archive (v{cipherSuite.KeylessStreamVersion()} hybrid streaming format).",
                    Filter = "EnigmaVault Archive (*.enigma)|*.enigma",
                    DefaultExt = EnigmaVaultFile.FileExtension,
                    FileName = secure
                        ? EnigmaSecureStreamContainerCodec.SuggestedContainerFilename()
                        : EnigmaStreamContainerCodec.SuggestedArchiveFilename(
                            Path.GetFileName(inputPath), config!),
                    InitialDirectory = Path.GetDirectoryName(inputPath)
                };

                if (saveDialog.ShowDialog(this) != true)
                {
                    SetStatus("Encryption cancelled.");
                    return;
                }

                var cancellation = BeginOperation();
                var byteProgress = MakeByteProgressHandler("Encrypting");
                SetIndeterminateProgress("Encrypting large file…");
                try
                {
                    await Task.Run(() =>
                    {
                        if (secure)
                        {
                            EnigmaSecureStreamContainerCodec.EncryptSingleFile(
                                inputPath,
                                Path.GetFileName(inputPath),
                                password!,
                                hideName,
                                saveDialog.FileName,
                                cipherSuite: cipherSuite);
                        }
                        else
                        {
                            EnigmaStreamContainerCodec.EncryptSingleFile(
                                inputPath,
                                Path.GetFileName(inputPath),
                                config!,
                                saveDialog.FileName,
                                byteProgress,
                                cancellation);
                        }
                    }, cancellation.Token);
                }
                catch (Exception ex)
                {
                    RemovePartialOutput(saveDialog.FileName);
                    SetStatus(BackgroundErrorMessage(ex), isError: ex is not OperationCanceledException);
                    return;
                }
                var streamNote = secure
                    ? (alpha36 ? "secure v15 streaming" : "secure v8 streaming")
                    : $"keyless v{cipherSuite.KeylessStreamVersion()} streaming";
                SetStatus($"Encrypted {Path.GetFileName(inputPath)} → {Path.GetFileName(saveDialog.FileName)} ({sourceBytes} bytes, {streamNote}).");
                return;
            }

            // 2.6.0: Secure mode writes the modern format (Argon2id +
            // AES-256-GCM, no Enigma). Classic keyless path below is unchanged.
            if (secure)
            {
                var archiveData = await Task.Run(() =>
                    SecureVault.Encrypt(File.ReadAllBytes(inputPath), Path.GetFileName(inputPath), password!, hideName));
                var secureDialog = new SaveFileDialog
                {
                    Title = hideName
                        ? "Save the secure archive (Argon2id + AES-256-GCM). The original filename is hidden."
                        : "Save the secure archive (Argon2id + AES-256-GCM). The original filename is stored in the clear inside the archive.",
                    Filter = "EnigmaVault Archive (*.enigma)|*.enigma",
                    DefaultExt = EnigmaVaultFile.FileExtension,
                    FileName = SecureVaultUI.SuggestedBasename(Path.GetFileName(inputPath), hideName),
                    InitialDirectory = Path.GetDirectoryName(inputPath)
                };
                if (secureDialog.ShowDialog(this) != true) { SetStatus("Encryption cancelled."); return; }
                try { ArchiveWriter.WriteAtomic(secureDialog.FileName, archiveData); }
                catch (Exception ex) { RemovePartialOutput(secureDialog.FileName); SetStatus(BackgroundErrorMessage(ex), isError: true); return; }
                SetStatus($"Encrypted {Path.GetFileName(inputPath)} → {Path.GetFileName(secureDialog.FileName)} ({sourceBytes} bytes, secure, filename {(hideName ? "hidden" : "visible")}).");
                return;
            }

            SetOperationInProgress(true);
            SetIndeterminateProgress("Encrypting…");

            var (encrypted, inputLength) = await Task.Run(() =>
            {
                // Secure ordinary sizes already returned via SecureVault above.
                // This branch remains for classic keyless only (and any legacy fallback).
                var result = secure
                    ? EnigmaSecureCodec.EncryptFromFile(
                        inputPath,
                        Path.GetFileName(inputPath),
                        password!,
                        hideName,
                        cipherSuite: cipherSuite)
                    : EnigmaFileCodec.EncryptFromFile(
                        inputPath,
                        Path.GetFileName(inputPath),
                        config!,
                        keylessFormat,
                        keylessEncryptFilename);
                return (result, sourceBytes);
            });

            var suggestedName = encrypted.SuggestedArchiveFilename;

            var legacySaveDialog = new SaveFileDialog
            {
                Title = secure
                    ? (hideName
                        ? "Save the AES-256-GCM secure archive. Its on-disk name reveals nothing about the original file."
                        : "Save the AES-256-GCM secure archive. The on-disk name is random; the original filename is stored in the clear inside the archive.")
                    : keylessFormat == 1 && cipherSuite == EnigmaCipherSuite.Classic
                        ? "Save the v1 legacy archive. The original filename is stored in plaintext inside the archive."
                        : keylessFormat == 2 && cipherSuite == EnigmaCipherSuite.Classic
                            ? "Save the v2 legacy archive. The on-disk filename is encrypted — only letters A–Z."
                            : keylessEncryptFilename
                                ? $"Save the v{cipherSuite.KeylessSingleVersion()} archive. The on-disk filename is encrypted."
                                : $"Save the v{cipherSuite.KeylessSingleVersion()} archive. The original filename is stored in the clear inside the archive.",
                Filter = "EnigmaVault Archive (*.enigma)|*.enigma",
                DefaultExt = EnigmaVaultFile.FileExtension,
                FileName = suggestedName,
                InitialDirectory = Path.GetDirectoryName(inputPath)
            };

            if (legacySaveDialog.ShowDialog(this) != true)
            {
                SetStatus("Encryption cancelled.");
                return;
            }

            ArchiveWriter.WriteAtomic(legacySaveDialog.FileName, encrypted.Data);
            string formatNote;
            if (secure)
            {
                formatNote = $" [secure {(alpha36 ? "v13" : "v5")}, filename {(hideName ? "hidden" : "visible")}]";
            }
            else if (keylessFormat == 1 && cipherSuite == EnigmaCipherSuite.Classic)
            {
                formatNote = " [keyless v1]";
            }
            else if (keylessFormat == 2 && cipherSuite == EnigmaCipherSuite.Classic)
            {
                formatNote = " [keyless v2]";
            }
            else
            {
                var label = cipherSuite switch
                {
                    EnigmaCipherSuite.Ascii => "ascii-94",
                    EnigmaCipherSuite.Alpha36 => "alpha-36",
                    _ => "keyless"
                };
                formatNote = $" [{label} v{cipherSuite.KeylessSingleVersion()}, filename {(keylessEncryptFilename ? "encrypted" : "visible")}]";
            }
            SetStatus($"Encrypted {Path.GetFileName(inputPath)} → {Path.GetFileName(legacySaveDialog.FileName)} ({inputLength} bytes){formatNote}.");
        }
        catch (Exception ex)
        {
            SetStatus(ex.Message, isError: true);
        }
        finally
        {
            SetOperationInProgress(false);
        }
    }

    private async void EncryptFolder_Click(object sender, RoutedEventArgs e)
    {
        if (_operationInProgress)
            return;

        try
        {
            string folderPath;
            if (!string.IsNullOrWhiteSpace(_selectedFolderPath))
            {
                folderPath = _selectedFolderPath;
            }
            else
            {
                var dialog = new OpenFolderDialog
                {
                    Title = "Choose a folder to encrypt as a container."
                };
                if (dialog.ShowDialog(this) != true)
                    return;
                folderPath = dialog.FolderName;
            }

            var secure = IsSecureMode;
            string? password = null;
            if (secure)
            {
                password = RequireSecurePassword();
                if (password is null)
                    return;
            }
            var alpha36 = UsesAlpha36Suite();
            var cipherSuite = SelectedCipherSuite();
            var config = secure ? null : CurrentConfigurationFromUI();
            var folderName = Path.GetFileName(folderPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));

            SetOperationInProgress(true);
            SetStatus("Preparing folder encryption...");

            var scanResult = await Task.Run(() => FolderContainerScan.Collect(folderPath));
            if (scanResult.SkippedPaths > 0)
                throw new EnigmaFileCodecException($"Cannot encrypt {scanResult.SkippedPaths} file(s) with unsupported paths.");
            if (scanResult.Candidates.Count == 0)
                throw new EnigmaFileCodecException("The folder contains no encryptable files.");

            var largest = scanResult.Candidates.Max(c => c.FileSize);
            var total = scanResult.Candidates.Sum(c => (long)c.FileSize);
            var useStreaming = EnigmaValidation.ShouldUseStreamingFormat(largest, total);
            var fileCount = scanResult.Candidates.Count;

            // 2.6.0: Secure mode writes the modern secure folder archive (ENCLPKG1
            // bundle sealed with Argon2id + AES-256-GCM, no Enigma). Large folders
            // still use the previous secure streaming format for now — see MERGE-NOTES.
            if (secure && !useStreaming)
            {
                var entries = SecureVaultUI.FolderEntries(folderPath);
                var archiveData = await Task.Run(() =>
                    SecureVault.Encrypt(SecureFolder.Pack(entries), folderName, password!, encryptFilename: true));
                var secureFolderDialog = new SaveFileDialog
                {
                    Title = "Save the secure folder archive (Argon2id + AES-256-GCM). Paths and the folder name are encrypted.",
                    Filter = "EnigmaVault Archive (*.enigma)|*.enigma",
                    DefaultExt = EnigmaVaultFile.FileExtension,
                    FileName = SecureVaultUI.SuggestedBasename(folderName, hideName: true),
                    InitialDirectory = Path.GetDirectoryName(folderPath)
                };
                if (secureFolderDialog.ShowDialog(this) != true) { SetStatus("Folder encryption cancelled."); return; }
                try { ArchiveWriter.WriteAtomic(secureFolderDialog.FileName, archiveData); }
                catch (Exception ex) { RemovePartialOutput(secureFolderDialog.FileName); SetStatus(BackgroundErrorMessage(ex), isError: true); return; }
                SetStatus($"Encrypted folder {folderName} → {Path.GetFileName(secureFolderDialog.FileName)} ({entries.Count} files, secure).");
                return;
            }

            var saveDialog = new SaveFileDialog
            {
                Title = useStreaming
                    ? (secure
                        ? (alpha36
                            ? "Save the large-folder secure container (v15 hybrid streaming format)."
                            : "Save the large-folder secure container (v8 hybrid streaming format).")
                        : $"Save the large-folder keyless container (v{cipherSuite.KeylessStreamVersion()} hybrid streaming format).")
                    : (secure
                        ? (alpha36
                            ? "Save the AES-256-GCM secure folder container (v14, Alpha-36)."
                            : "Save the AES-256-GCM secure folder container. Paths and the folder name are encrypted.")
                        : $"Save the v{cipherSuite.KeylessFolderVersion()} folder container. Paths are encrypted."),
                Filter = "EnigmaVault Archive (*.enigma)|*.enigma",
                DefaultExt = EnigmaVaultFile.FileExtension,
                FileName = secure
                    ? (useStreaming
                        ? EnigmaSecureStreamContainerCodec.SuggestedContainerFilename()
                        : EnigmaSecureContainerCodec.SuggestedContainerFilename())
                    : EnigmaContainerCodec.SuggestedContainerFilename(folderName, config!),
                InitialDirectory = Path.GetDirectoryName(folderPath)
            };

            if (saveDialog.ShowDialog(this) != true)
            {
                SetStatus("Folder encryption cancelled.");
                return;
            }

            if (useStreaming)
            {
                var cancellation = BeginOperation();
                SetIndeterminateProgress("Encrypting folder… (large files may take several minutes).");
                try
                {
                    await Task.Run(() =>
                    {
                        var progress = MakeContainerProgressHandler("Encrypting");

                        if (secure)
                        {
                            EnigmaSecureStreamContainerCodec.CreateContainer(
                                folderPath, password!, saveDialog.FileName,
                                cipherSuite: cipherSuite, onProgress: progress);
                        }
                        else
                        {
                            EnigmaStreamContainerCodec.CreateContainer(
                                folderPath, config!, saveDialog.FileName, onProgress: progress, cancellation);
                        }
                    }, cancellation.Token);
                }
                catch (Exception ex)
                {
                    RemovePartialOutput(saveDialog.FileName);
                    SetStatus(BackgroundErrorMessage(ex), isError: ex is not OperationCanceledException);
                    return;
                }
                var folderStreamNote = secure
                    ? (alpha36 ? "secure v15 streaming" : "secure v8 streaming")
                    : $"keyless v{cipherSuite.KeylessStreamVersion()} streaming";
                SetStatus($"Encrypted folder {folderName} → {Path.GetFileName(saveDialog.FileName)} ({fileCount} files, {folderStreamNote}).");
                return;
            }

            var folderCancellation = BeginOperation();
            SetIndeterminateProgress("Encrypting folder…");
            var result = await Task.Run(() =>
            {
                var progress = MakeContainerProgressHandler("Encrypting");

                if (secure)
                {
                    var container = EnigmaSecureContainerCodec.CreateContainer(
                        folderPath, password!, cipherSuite: cipherSuite, onProgress: progress);
                    return new FolderEncryptResult(
                        container,
                        EnigmaSecureContainerCodec.SuggestedContainerFilename(),
                        EnigmaSecureContainerCodec.Decode(container).EntryCount,
                        Secure: true,
                        Streaming: false);
                }

                var keylessContainer = EnigmaContainerCodec.CreateContainer(folderPath, config!, onProgress: progress);
                var encryptedLabel = EnigmaContainerCodec.ListEncryptedLabel(keylessContainer);
                return new FolderEncryptResult(
                    keylessContainer,
                    EnigmaContainerCodec.SuggestedContainerFilename(encryptedLabel),
                    EnigmaContainerCodec.ListEncryptedPaths(keylessContainer).Count,
                    Secure: false,
                    Streaming: false);
            }, folderCancellation.Token);

            try
            {
                OperationCancel.Check(folderCancellation);
                ArchiveWriter.WriteAtomic(saveDialog.FileName, result.Container!);
                var inlineNote = result.Secure
                    ? (alpha36 ? "secure v14" : "secure v6")
                    : $"v{cipherSuite.KeylessFolderVersion()}";
                SetStatus($"Encrypted folder {folderName} → {Path.GetFileName(saveDialog.FileName)} ({result.FileCount} files, {inlineNote} container).");
            }
            catch (Exception ex)
            {
                RemovePartialOutput(saveDialog.FileName);
                SetStatus(BackgroundErrorMessage(ex), isError: ex is not OperationCanceledException);
            }
        }
        catch (Exception ex)
        {
            SetStatus(ex.Message, isError: true);
        }
        finally
        {
            SetOperationInProgress(false);
        }
    }

    private void DecryptFile_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Choose a .enigma or .enclave archive to open.",
            Filter = "Encrypted archive (*.enigma;*.enclave)|*.enigma;*.enclave|All files (*.*)|*.*",
            DefaultExt = EnigmaVaultFile.FileExtension,
            CheckFileExists = true
        };

        if (dialog.ShowDialog(this) == true)
            PerformOpenArchive(dialog.FileName);
    }

    private async void PerformOpenArchive(string inputPath)
    {
        if (_operationInProgress)
            return;

        try
        {
            if (!ReadableFile.CanRead(inputPath))
                throw new EnigmaFileCodecException($"Cannot read file: {Path.GetFileName(inputPath)}.");

            // 2.6.0: modern secure archives are binary (ENCLAVE1 magic), not the
            // classic "ENIGMAVAULT vN" text header. Route them first.
            if (SecureVaultUI.FileIsSecureVault(inputPath))
            {
                await PerformOpenSecureVaultArchive(inputPath);
                return;
            }

            SetOperationInProgress(true);
            SetIndeterminateProgress("Reading archive…");
            var version = await Task.Run(() => EnigmaHybridArchive.PeekVersion(inputPath));
            SetOperationInProgress(false);

            if (version == EnigmaSecureStreamContainer.CurrentVersion
                || version == EnigmaSecureStreamContainer.Alpha36Version)
                await PerformOpenSecureStreamArchive(inputPath);
            else if (version == EnigmaStreamContainer.CurrentVersion
                || version == EnigmaStreamContainer.Alpha36Version
                || version == EnigmaStreamContainer.AsciiVersion)
                await PerformOpenStreamArchive(inputPath);
            else if (version == EnigmaSecureContainer.CurrentVersion
                || version == EnigmaSecureContainer.Alpha36Version)
            {
                var archiveData = await Task.Run(() => ReadBoundedFile(inputPath, EnigmaValidation.MaxArchiveBytes));
                await PerformExtractSecureContainer(archiveData, inputPath);
            }
            else if (version == EnigmaSecureFile.CurrentVersion
                || version == EnigmaSecureFile.Alpha36Version)
            {
                var archiveData = await Task.Run(() => ReadBoundedFile(inputPath, EnigmaValidation.MaxArchiveBytes));
                await PerformDecryptSecureFile(archiveData, inputPath);
            }
            else if (version == EnigmaVaultContainer.CurrentVersion
                || version == EnigmaVaultContainer.Alpha36Version
                || version == EnigmaVaultContainer.AsciiVersion)
            {
                var archiveData = await Task.Run(() => ReadBoundedFile(inputPath, EnigmaValidation.MaxArchiveBytes));
                await PerformExtractContainer(archiveData, inputPath);
            }
            else if (version > EnigmaVaultFile.MaxSupportedVersion)
                throw new EnigmaFileCodecException($"Unsupported EnigmaVault format version: {version}.");
            else
            {
                var archiveData = await Task.Run(() => ReadBoundedFile(inputPath, EnigmaValidation.MaxArchiveBytes));
                await PerformDecryptSingleFile(archiveData, inputPath);
            }
        }
        catch (Exception ex)
        {
            SetStatus(ex.Message, isError: true);
        }
        finally
        {
            // Peek/read path may leave the UI busy if an exception occurs before a sub-handler
            // clears it (or if a sub-handler returned early after BeginOperation).
            if (_operationInProgress && _activeCancellation is null)
                SetOperationInProgress(false);
        }
    }

    // 2.6.0: open a modern secure archive (Argon2id + AES-256-GCM, no Enigma).
    // Handles single files and folder bundles; interoperable with Enclave.
    private async Task PerformOpenSecureVaultArchive(string inputPath)
    {
        SetAppMode(secure: true);
        string? fieldPassword = PasswordField.Password.Length > 0 ? PasswordField.Password : null;
        string password;
        if (fieldPassword != null) password = fieldPassword;
        else
        {
            var entered = PromptForPassword($"Enter the password to open {Path.GetFileName(inputPath)}.");
            if (entered is null) return;
            password = entered;
            PasswordField.Password = password;
        }

        try
        {
            SetOperationInProgress(true);
            SetIndeterminateProgress("Decrypting…");
            var (payload, name) = await Task.Run(() =>
            {
                var data = ReadBoundedFile(inputPath, EnigmaValidation.MaxArchiveBytes);
                var r = SecureVault.Decrypt(data, password);
                return (r.Payload, r.Filename);
            });

            if (SecureVaultUI.PayloadIsFolder(payload))
            {
                var entries = SecureFolder.Unpack(payload);
                var dlg = new Microsoft.Win32.OpenFolderDialog { Title = $"Choose where to extract \"{name}\"" };
                if (dlg.ShowDialog(this) == true)
                {
                    string dest = Path.Combine(dlg.FolderName, name);
                    int count = await Task.Run(() => SecureVaultUI.WriteFolder(entries, dest));
                    SetStatus($"Extracted {count} file(s) → {Path.GetFileName(dest)} (secure).");
                }
            }
            else
            {
                var dlg = new SaveFileDialog { FileName = name, Title = "Save the decrypted file" };
                if (dlg.ShowDialog(this) == true)
                {
                    ArchiveWriter.WriteAtomic(dlg.FileName, payload);
                    SetStatus($"Decrypted {Path.GetFileName(inputPath)} → {Path.GetFileName(dlg.FileName)} (secure).");
                }
            }
        }
        catch (Exception ex)
        {
            SetStatus(ex.Message, isError: true);
        }
        finally
        {
            SetOperationInProgress(false);
        }
    }

    private async Task PerformDecryptSecureFile(byte[] data, string inputPath)
    {
        SetAppMode(secure: true);
        string? fieldPassword = PasswordField.Password.Length > 0 ? PasswordField.Password : null;
        while (true)
        {
            string password;
            if (fieldPassword != null)
            {
                password = fieldPassword;
                fieldPassword = null;
            }
            else
            {
                var entered = PromptForPassword($"Enter the password to open {Path.GetFileName(inputPath)}.");
                if (entered == null) { SetStatus("Open cancelled."); return; }
                password = entered;
            }

            try
            {
                SetIndeterminateProgress("Decrypting…");
                var preview = await Task.Run(() => EnigmaSecureCodec.DecryptPreview(data, password));

                _configuration = preview.Configuration;
                RefreshMachineFields();

                var saveDialog = new SaveFileDialog
                {
                    Title = "Save the decrypted original file.",
                    FileName = preview.Filename,
                    InitialDirectory = Path.GetDirectoryName(inputPath)
                };

                if (saveDialog.ShowDialog(this) != true)
                    return;

                var cancellation = BeginOperation();
                try
                {
                    var streamed = await Task.Run(() =>
                        EnigmaSecureCodec.DecryptPayloadToFile(
                            data, password, saveDialog.FileName, cancellation),
                        cancellation.Token);
                    SetStatus($"Decrypted {Path.GetFileName(inputPath)} → {Path.GetFileName(saveDialog.FileName)} ({streamed.ByteCount} bytes, secure v5).");
                }
                catch (Exception ex)
                {
                    RemovePartialOutput(saveDialog.FileName);
                    SetStatus(BackgroundErrorMessage(ex), isError: ex is not OperationCanceledException);
                }
                finally
                {
                    SetOperationInProgress(false);
                }
                return;
            }
            catch (EnigmaCryptoException)
            {
                SetStatus("Incorrect password. Try again.", isError: true);
            }
        }
    }

    private async Task ExtractSecureContainerAsync(
        byte[] data,
        string password,
        string destination,
        string inputPath,
        string folderName)
    {
        if (_operationInProgress)
            return;

        var cancellation = BeginOperation();
        try
        {
            var written = await Task.Run(() =>
            {
                var progress = MakeContainerProgressHandler("Extracting");
                return EnigmaSecureContainerCodec.ExtractContainer(data, password, destination, onProgress: progress);
            }, cancellation.Token);
            SetStatus($"Extracted {Path.GetFileName(inputPath)} → {destination} as {folderName} ({written.Count} files, secure v6).");
        }
        catch (Exception ex)
        {
            HandleExtractFailure(ex, destination);
        }
        finally
        {
            SetOperationInProgress(false);
        }
    }

    private async Task PerformExtractSecureContainer(byte[] data, string inputPath)
    {
        SetAppMode(secure: true);
        string? fieldPassword = PasswordField.Password.Length > 0 ? PasswordField.Password : null;
        while (true)
        {
            string password;
            if (fieldPassword != null)
            {
                password = fieldPassword;
                fieldPassword = null;
            }
            else
            {
                var entered = PromptForPassword($"Enter the password to open {Path.GetFileName(inputPath)}.");
                if (entered == null) { SetStatus("Open cancelled."); return; }
                password = entered;
            }

            try
            {
                var folderName = EnigmaSecureContainerCodec.FolderName(data, password);
                var paths = EnigmaSecureContainerCodec.ListPaths(data, password);
                var destination = UniqueDirectory(Path.GetDirectoryName(Path.GetFullPath(inputPath))!, folderName);

                if (!ConfirmSecureExtract(folderName, paths, Path.GetFileName(inputPath), destination))
                    return;

                await ExtractSecureContainerAsync(data, password, destination, inputPath, folderName);
                return;
            }
            catch (EnigmaCryptoException)
            {
                SetStatus("Incorrect password. Try again.", isError: true);
                // loop and re-prompt
            }
        }
    }

    /// <summary>Modal password prompt used when opening a secure archive. Returns null if cancelled.</summary>
    private string? PromptForPassword(string message)
    {
        var dialog = new Window
        {
            Title = "Password required",
            Width = 400,
            SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Owner = this,
            ResizeMode = ResizeMode.NoResize,
            ShowInTaskbar = false,
            Background = (Brush)FindResource("BackgroundBrush")
        };

        var panel = new StackPanel { Margin = new Thickness(16) };
        panel.Children.Add(new TextBlock
        {
            Text = message,
            TextWrapping = TextWrapping.Wrap,
            Foreground = (Brush)FindResource("TextBrush"),
            Margin = new Thickness(0, 0, 0, 10)
        });

        var box = new PasswordBox { Style = (Style)FindResource("InputPasswordBoxStyle") };
        panel.Children.Add(box);

        var buttonRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Margin = new Thickness(0, 12, 0, 0)
        };
        var ok = new Button { Content = "Open", Style = (Style)FindResource("PrimaryButtonStyle"), IsDefault = true, MinWidth = 72 };
        var cancel = new Button { Content = "Cancel", Style = (Style)FindResource("SecondaryButtonStyle"), IsCancel = true, MinWidth = 72, Margin = new Thickness(8, 0, 0, 0) };
        buttonRow.Children.Add(ok);
        buttonRow.Children.Add(cancel);
        panel.Children.Add(buttonRow);

        dialog.Content = panel;

        string? result = null;
        ok.Click += (_, _) => { result = box.Password; dialog.DialogResult = true; };
        dialog.Loaded += (_, _) => box.Focus();

        return dialog.ShowDialog() == true ? result : null;
    }

    private static bool ConfirmSecureExtract(
        string folderName,
        IReadOnlyList<string> paths,
        string archiveName,
        string extractPath)
    {
        var preview = FormatEncryptedPreview(paths);
        var message =
            $"{archiveName}\nFolder: {folderName}\n{paths.Count} file(s):\n\n{preview}\n\nExtract to:\n{extractPath}";
        return MessageBox.Show(
            message,
            "Extract secure container?",
            MessageBoxButton.OKCancel,
            MessageBoxImage.Information) == MessageBoxResult.OK;
    }

    private static string UniqueDirectory(string parent, string name)
    {
        var baseDir = Path.Combine(parent, name);
        if (!Directory.Exists(baseDir))
            return baseDir;

        var n = 2;
        while (true)
        {
            var candidate = Path.Combine(parent, $"{name} {n}");
            if (!Directory.Exists(candidate))
                return candidate;
            n++;
        }
    }

    private async Task PerformOpenStreamArchive(string inputPath)
    {
        var container = EnigmaStreamContainerCodec.DecodeMetadata(inputPath);
        if (container.EntryCount == 1 && container.EncryptedLabel is null)
        {
            // Named distinctly from the folder-extract cancellation below (CS0136).
            var singleFileCancellation = BeginOperation();
            string? outputPath = null;
            try
            {
                var byteProgress = MakeByteProgressHandler("Decrypting");
                SetIndeterminateProgress("Decrypting…");
                var preview = await Task.Run(() => EnigmaStreamContainerCodec.DecryptSingleFilePreview(inputPath), singleFileCancellation.Token);
                _configuration = preview.Configuration;
                RefreshMachineFields();

                var saveDialog = new SaveFileDialog
                {
                    Title = "Save the decrypted original file (v7 streaming).",
                    FileName = preview.Filename,
                    InitialDirectory = Path.GetDirectoryName(inputPath)
                };

                if (saveDialog.ShowDialog(this) != true)
                    return;

                outputPath = saveDialog.FileName;
                var bytes = await Task.Run(() =>
                    EnigmaStreamContainerCodec.DecryptSingleFilePayload(
                        inputPath, saveDialog.FileName, byteProgress, singleFileCancellation), singleFileCancellation.Token);
                SetStatus($"Decrypted {Path.GetFileName(inputPath)} → {Path.GetFileName(saveDialog.FileName)} ({bytes} bytes, keyless v7 streaming).");
            }
            catch (Exception ex)
            {
                RemovePartialOutput(outputPath);
                SetStatus(BackgroundErrorMessage(ex), isError: ex is not OperationCanceledException);
            }
            finally
            {
                SetOperationInProgress(false);
            }
            return;
        }

        var folderName = EnigmaStreamContainerCodec.DecodeFolderName(inputPath);
        var paths = EnigmaStreamContainerCodec.ListPaths(inputPath);
        var destination = UniqueDirectory(Path.GetDirectoryName(Path.GetFullPath(inputPath))!, folderName);
        if (!ConfirmExtract(paths, Path.GetFileName(inputPath), destination))
            return;

        var cancellation = BeginOperation();
        try
        {
            var written = await Task.Run(() =>
            {
                var progress = MakeContainerProgressHandler("Extracting");
                return EnigmaStreamContainerCodec.ExtractContainer(inputPath, destination, onProgress: progress, cancellation);
            }, cancellation.Token);
            SetStatus($"Extracted {Path.GetFileName(inputPath)} → {destination} as {folderName} ({written.Count} files, keyless v7 streaming).");
        }
        catch (Exception ex)
        {
            HandleExtractFailure(ex, destination);
        }
        finally
        {
            SetOperationInProgress(false);
        }
    }

    private async Task PerformOpenSecureStreamArchive(string inputPath)
    {
        SetAppMode(secure: true);
        string? fieldPassword = PasswordField.Password.Length > 0 ? PasswordField.Password : null;
        while (true)
        {
            string password;
            if (fieldPassword != null)
            {
                password = fieldPassword;
                fieldPassword = null;
            }
            else
            {
                var entered = PromptForPassword($"Enter the password to open {Path.GetFileName(inputPath)}.");
                if (entered == null) { SetStatus("Open cancelled."); return; }
                password = entered;
            }

            try
            {
                var container = EnigmaSecureStreamContainerCodec.DecodeMetadata(inputPath);
                if (container.EntryCount == 1 && container.FilenameEncrypted is not null)
                {
                    SetOperationInProgress(true);
                    try
                    {
                        SetStatus("Decrypting...");
                        var preview = await Task.Run(() =>
                            EnigmaSecureStreamContainerCodec.DecryptSingleFilePreview(inputPath, password));
                        _configuration = preview.Configuration;
                        RefreshMachineFields();

                        var saveDialog = new SaveFileDialog
                        {
                            Title = "Save the decrypted original file (v8 streaming).",
                            FileName = preview.Filename,
                            InitialDirectory = Path.GetDirectoryName(inputPath)
                        };

                        if (saveDialog.ShowDialog(this) != true)
                            return;

                        var bytes = await Task.Run(() =>
                            EnigmaSecureStreamContainerCodec.DecryptSingleFilePayload(
                                inputPath, password, saveDialog.FileName));
                        SetStatus($"Decrypted {Path.GetFileName(inputPath)} → {Path.GetFileName(saveDialog.FileName)} ({bytes} bytes, secure v8 streaming).");
                    }
                    finally
                    {
                        SetOperationInProgress(false);
                    }
                    return;
                }

                var folderName = EnigmaSecureStreamContainerCodec.FolderName(inputPath, password);
                var paths = EnigmaSecureStreamContainerCodec.ListPaths(inputPath, password);
                var destination = UniqueDirectory(Path.GetDirectoryName(Path.GetFullPath(inputPath))!, folderName);
                if (!ConfirmSecureExtract(folderName, paths, Path.GetFileName(inputPath), destination))
                    return;

                var cancellation = BeginOperation();
                try
                {
                    var written = await Task.Run(() =>
                    {
                        // Marshal progress to the UI thread (same as MakeContainerProgressHandler).
                        var progress = MakeContainerProgressHandler("Extracting");
                        return EnigmaSecureStreamContainerCodec.ExtractContainer(
                            inputPath, password, destination, onProgress: progress);
                    }, cancellation.Token);
                    SetStatus($"Extracted {Path.GetFileName(inputPath)} → {destination} as {folderName} ({written.Count} files, secure v8 streaming).");
                }
                catch (Exception ex)
                {
                    HandleExtractFailure(ex, destination);
                }
                finally
                {
                    SetOperationInProgress(false);
                }
                return;
            }
            catch (EnigmaCryptoException)
            {
                SetStatus("Incorrect password. Try again.", isError: true);
            }
        }
    }

    private static bool ConfirmExtract(
        IReadOnlyList<string> paths,
        string archiveName,
        string extractPath)
    {
        var preview = FormatEncryptedPreview(paths);
        var message =
            $"{archiveName}\n{paths.Count} file(s):\n\n{preview}\n\nExtract to:\n{extractPath}";
        return MessageBox.Show(
            message,
            "Extract streaming container?",
            MessageBoxButton.OKCancel,
            MessageBoxImage.Information) == MessageBoxResult.OK;
    }

    private async Task PerformDecryptSingleFile(byte[] data, string inputPath)
    {
        SetStatus("Decrypting...");
        var preview = await Task.Run(() => EnigmaFileCodec.DecryptPreview(data));

        _configuration = preview.Configuration;
        RefreshMachineFields();

        var saveDialog = new SaveFileDialog
        {
            Title = "Save the decrypted original file.",
            FileName = preview.Filename,
            InitialDirectory = Path.GetDirectoryName(inputPath)
        };

        if (saveDialog.ShowDialog(this) != true)
            return;

        var cancellation = BeginOperation();
        try
        {
            var streamed = await Task.Run(() =>
                EnigmaFileCodec.DecryptPayloadToFile(data, saveDialog.FileName, cancellation),
                cancellation.Token);
            SetStatus($"Decrypted {Path.GetFileName(inputPath)} → {Path.GetFileName(saveDialog.FileName)} ({streamed.ByteCount} bytes). Machine settings restored from archive.");
        }
        catch (Exception ex)
        {
            RemovePartialOutput(saveDialog.FileName);
            SetStatus(BackgroundErrorMessage(ex), isError: ex is not OperationCanceledException);
        }
        finally
        {
            SetOperationInProgress(false);
        }
    }

    private async Task PerformExtractContainer(byte[] data, string inputPath)
    {
        var encryptedLabel = EnigmaContainerCodec.ListEncryptedLabel(data);
        var encryptedPaths = EnigmaContainerCodec.ListEncryptedPaths(data);
        var destination = EnigmaContainerCodec.DefaultExtractDirectory(inputPath, data);
        var folderName = EnigmaContainerCodec.DecodeFolderName(data);

        if (!ConfirmContainerExtract(encryptedLabel, encryptedPaths, Path.GetFileName(inputPath), destination))
            return;

        if (_operationInProgress)
            return;

        var cancellation = BeginOperation();
        try
        {
            var written = await Task.Run(() =>
            {
                var progress = MakeContainerProgressHandler("Extracting");
                return EnigmaContainerCodec.ExtractContainer(data, destination, onProgress: progress);
            }, cancellation.Token);
            SetStatus($"Extracted {Path.GetFileName(inputPath)} → {destination} as {folderName} ({written.Count} files).");
        }
        catch (Exception ex)
        {
            HandleExtractFailure(ex, destination);
        }
        finally
        {
            SetOperationInProgress(false);
        }
    }

    private static bool ConfirmContainerExtract(
        string encryptedLabel,
        IReadOnlyList<string> encryptedPaths,
        string archiveName,
        string extractPath)
    {
        var preview = FormatEncryptedPreview(encryptedPaths);
        var labelText = string.IsNullOrEmpty(encryptedLabel) ? "(none)" : TruncateDisplay(encryptedLabel, 64);
        var message =
            $"{archiveName}\nEncrypted folder name: {labelText}\n{encryptedPaths.Count} encrypted path(s):\n\n{preview}\n\nExtract to:\n{extractPath}";
        return MessageBox.Show(
            message,
            "Extract folder container?",
            MessageBoxButton.OKCancel,
            MessageBoxImage.Information) == MessageBoxResult.OK;
    }

    /// <summary>Shorten long ciphertext paths/labels so extract confirmation dialogs stay on-screen.</summary>
    private static string TruncateDisplay(string text, int maxChars = 48)
    {
        if (string.IsNullOrEmpty(text) || text.Length <= maxChars)
            return text;
        return text[..maxChars] + "…";
    }

    private static string FormatEncryptedPreview(IReadOnlyList<string> paths)
    {
        // Cap line count and line length: pair-encoded paths (esp. ASCII-94) are very long.
        const int maxLines = 8;
        var lines = paths.Take(maxLines).Select(p => TruncateDisplay(p));
        var body = string.Join('\n', lines);
        if (paths.Count > maxLines)
            body += $"\n… and {paths.Count - maxLines} more";
        return body;
    }

    private void ProcessPendingFiles(List<string> files)
    {
        if (files.Count == 0)
            return;

        OpenFiles(files);
    }

    private static byte[] ReadBoundedFile(string path, int maxBytes)
    {
        var info = new FileInfo(path);
        if (info.Length > maxBytes)
        {
            throw new EnigmaFileCodecException(
                maxBytes == EnigmaValidation.MaxArchiveBytes
                    ? "This archive exceeds the maximum supported size."
                    : "The encrypted payload exceeds the maximum supported size.");
        }

        return File.ReadAllBytes(path);
    }

}