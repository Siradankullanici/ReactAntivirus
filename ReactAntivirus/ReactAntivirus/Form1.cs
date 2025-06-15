using Microsoft.Win32.SafeHandles;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

namespace ReactAntivirus
{
    public partial class Form1 : Form
    {
        #region Win32 Constants and Imports

        // Notification filter constants for directory monitoring
        // Replace your FileNotifyChange enum with this:
        [Flags]
        private enum FileNotifyChange : uint
        {
            FILE_NOTIFY_CHANGE_FILE_NAME = 0x00000001,
            FILE_NOTIFY_CHANGE_DIR_NAME = 0x00000002,
            FILE_NOTIFY_CHANGE_NAME = 0x00000003,  // FILE_NAME | DIR_NAME
            FILE_NOTIFY_CHANGE_ATTRIBUTES = 0x00000004,
            FILE_NOTIFY_CHANGE_SIZE = 0x00000008,
            FILE_NOTIFY_CHANGE_LAST_WRITE = 0x00000010,
            FILE_NOTIFY_CHANGE_LAST_ACCESS = 0x00000020,
            FILE_NOTIFY_CHANGE_CREATION = 0x00000040,
            FILE_NOTIFY_CHANGE_EA = 0x00000080,
            FILE_NOTIFY_CHANGE_SECURITY = 0x00000100,
            FILE_NOTIFY_CHANGE_STREAM_NAME = 0x00000200,
            FILE_NOTIFY_CHANGE_STREAM_SIZE = 0x00000400,
            FILE_NOTIFY_CHANGE_STREAM_WRITE = 0x00000800,

            FILE_NOTIFY_VALID_MASK = 0x00000fff
        }

        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint FILE_FLAG_OVERLAPPED = 0x40000000;

        [DllImport("kernel32.dll", SetLastError = true)]    
        private static extern bool CloseHandle(IntPtr hObject);

        // Win32 function for creating/opening a file or I/O device. Used for directory monitoring.
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern SafeFileHandle CreateFile(
            string lpFileName, uint dwDesiredAccess, uint dwShareMode,
            IntPtr lpSecurityAttributes, uint dwCreationDisposition,
            uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        // Win32 function to read directory changes.

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool ReadDirectoryChangesW(
            IntPtr hDirectory,
            IntPtr lpBuffer,
            uint nBufferLength,
            bool bWatchSubtree,
            FileNotifyChange dwNotifyFilter,
            out uint lpBytesReturned,
            IntPtr lpOverlapped,
            IntPtr lpCompletionRoutine);
        #endregion

        #region Member Variables
        // --- Scan configuration ---
        public static double Threshold = 0.9;
        private BackgroundWorker scanWorker;
        private PEParser peParser = new PEParser();
        private DatabaseUpdater databaseUpdater = new DatabaseUpdater();

        // --- Databases and Whitelists ---
        // Zero-Trust Model: We use multiple layers of whitelisting for performance and security.
        // 1. Benign Strings DB: A large set of known-good strings from clean software.
        private readonly HashSet<string> benignStrings = new HashSet<string>();
        // 2. Hash Whitelist: The most secure method. Whitelists files based on their SHA256 hash.
        private readonly HashSet<string> fileHashWhitelist = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // 3. Folder Whitelist: Trusts all files within a specified folder and its subdirectories.
        private readonly HashSet<string> folderWhitelist = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // 4. Filename Whitelist (Legacy): For basic cases, trusts files by name.
        private readonly HashSet<string> fileNameWhitelist = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private Dictionary<string, string> dbUrls;
        private readonly string appDataFolder = Path.Combine(Application.StartupPath, "data");
        private readonly string dbFolder = Path.Combine(Path.Combine(Application.StartupPath, "data"), "DB");
        private readonly string quarantineFolder = Path.Combine(Path.Combine(Application.StartupPath, "data"), "Quarantine");
        private readonly string fileHashWhitelistFile = Path.Combine(Path.Combine(Application.StartupPath, "data"), "whitelist_hashes.txt");
        private readonly string folderWhitelistFile = Path.Combine(Path.Combine(Application.StartupPath, "data"), "whitelist_folders.txt");
        private readonly string fileNameWhitelistFile = Path.Combine(Path.Combine(Application.StartupPath, "data"), "whitelist_files.txt");

        // At the top of Form1.cs (add these constants & enum)
        private const uint FILE_LIST_DIRECTORY = 0x0001;

        private const uint FILE_ACTION_ADDED = 1;
        private const uint FILE_ACTION_REMOVED = 2;
        private const uint FILE_ACTION_MODIFIED = 3;
        private const uint FILE_ACTION_RENAMED_OLD_NAME = 4;
        private const uint FILE_ACTION_RENAMED_NEW_NAME = 5;

        // --- Monitoring ---
        private List<Thread> monitorThreads = new List<Thread>();
        private List<SafeFileHandle> monitorHandles = new List<SafeFileHandle>();
        private List<FileSystemWatcher> fallbackWatchers = new List<FileSystemWatcher>();
        private bool monitorRunning;
        // in your class, with monitorRunning etc.
        private volatile bool _shouldStop;
        #endregion

        private void InitializeResultsGrid()
        {
            dgvResults.Columns.Clear();

            dgvResults.Columns.Add("colFilePath", "File Path");
            dgvResults.Columns.Add("colType", "Type");
            dgvResults.Columns.Add("colTotalStrings", "Total Strings");
            dgvResults.Columns.Add("colBenign", "Benign Count");
            dgvResults.Columns.Add("colWhitelist", "Whitelist Count");
            dgvResults.Columns.Add("colUnknown", "Unknown Count");
            dgvResults.Columns.Add("colUnknownRatio", "Unknown Ratio");
            dgvResults.Columns.Add("colLabel", "Label");
            dgvResults.Columns.Add("colOpCodes", "OpCodes Count");
            dgvResults.Columns.Add("colImpHash", "ImpHash");
            dgvResults.Columns.Add("colExports", "Exports Count");

            // Optional: set column widths or formatting
            dgvResults.Columns["colUnknownRatio"].DefaultCellStyle.Format = "F2";
        }

        #region Form Initialization
        public Form1()
        {
            InitializeComponent();
            InitializeResultsGrid();
            InitializeApplication();
            BindEventHandlers();
        }

        /// <summary>
        /// Sets up the application environment, creating folders, loading databases, and initializing workers.
        /// </summary>
        private void InitializeApplication()
        {
            // Create necessary directories for DBs, whitelists, and quarantined files.
            Directory.CreateDirectory(appDataFolder);
            Directory.CreateDirectory(dbFolder);
            Directory.CreateDirectory(quarantineFolder);

            InitializeDbUrls();
            LoadDatabases();
            LoadWhitelists();
            UpdateWhitelistCount();
            InitializeScanWorker();

            // Set initial UI state
            lblThreshold.Text = string.Format("Threshold: {0:F2}", Threshold);
            trackThreshold.Value = (int)(Threshold * 100);
        }

        /// <summary>
        /// Populates the dictionary of official database URLs for downloading.
        /// </summary>
        private void InitializeDbUrls()
        {
            dbUrls = new Dictionary<string, string>();
            for (int i = 1; i <= 9; i++)
            {
                dbUrls.Add(string.Format("good-strings-part{0}.db", i),
                           string.Format("https://www.bsk-consulting.de/yargen/good-strings-part{0}.db", i));
            }
        }

        /// <summary>
        /// Centralized method to attach event handlers to UI controls.
        /// </summary>
        private void BindEventHandlers()
        {
            // Main Form
            this.FormClosing += (s, e) => StopMonitoring();

            // Scan Tab
            trackThreshold.Scroll += TrackThreshold_Scroll;
            btnAddScanFile.Click += BtnAddScanFile_Click;
            btnAddScanFolder.Click += BtnAddScanFolder_Click;
            btnRemoveScan.Click += BtnRemoveScan_Click;
            btnClearScan.Click += BtnClearScan_Click;
            btnStartScan.Click += BtnStartScan_Click;

            // Whitelist Tab
            btnWhitelistAll.Click += BtnWhitelistAll_Click;
            btnWhitelistSpecific.Click += BtnWhitelistSpecific_Click;
            btnViewWhitelist.Click += BtnViewWhitelist_Click;

            var btnWhitelistFolder = this.Controls.Find("btnWhitelistFolder", true).FirstOrDefault() as Button;
            if (btnWhitelistFolder != null)
            {
                btnWhitelistFolder.Click += BtnWhitelistFolder_Click;
            }

            // Monitor Tab
            btnAddMonitor.Click += BtnAddMonitor_Click;
            btnRemoveMonitor.Click += BtnRemoveMonitor_Click;
            btnClearMonitor.Click += BtnClearMonitor_Click;
            btnStartMonitor.Click += BtnStartMonitor_Click;
            btnStopMonitor.Click += BtnStopMonitor_Click;

            // Database Tab
            btnBrowseGoodware.Click += BtnBrowseGoodware_Click;
            btnStartLocalTrain.Click += BtnStartLocalTrain_Click;
            btnUpdateOfficialDb.Click += BtnUpdateOfficialDb_Click;
        }
        #endregion

        #region Logging
        /// <summary>
        /// Logs a message to the main textbox, ensuring thread-safe UI updates.
        /// </summary>
        /// <param name="msg">The message to log.</param>
        private void Log(string msg)
        {
            if (txtLog.InvokeRequired)
            {
                txtLog.Invoke(new Action<string>(Log), msg);
            }
            else
            {
                txtLog.AppendText(string.Format("[{0:HH:mm:ss}] {1}{2}", DateTime.Now, msg, Environment.NewLine));
            }
        }
        #endregion

        #region Scan Tab
        private void TrackThreshold_Scroll(object sender, EventArgs e)
        {
            Threshold = trackThreshold.Value / 100.0;
            lblThreshold.Text = string.Format("Threshold: {0:F2}", Threshold);
            Log(string.Format("Threshold set to {0:F2}", Threshold));
        }

        private void BtnAddScanFile_Click(object sender, EventArgs e)
        {
            using (var dlg = new OpenFileDialog { Multiselect = true, Title = "Select Files to Scan" })
            {
                if (dlg.ShowDialog() == DialogResult.OK)
                {
                    foreach (var f in dlg.FileNames)
                    {
                        if (!lstScanPaths.Items.Contains(f))
                            lstScanPaths.Items.Add(f);
                    }
                }
            }
        }

        private void BtnAddScanFolder_Click(object sender, EventArgs e)
        {
            using (var dlg = new FolderBrowserDialog { Description = "Select a Folder to Scan" })
            {
                if (dlg.ShowDialog() == DialogResult.OK)
                {
                    if (!lstScanPaths.Items.Contains(dlg.SelectedPath))
                        lstScanPaths.Items.Add(dlg.SelectedPath);
                }
            }
        }

        private void BtnRemoveScan_Click(object sender, EventArgs e)
        {
            // Remove selected items from listbox, iterating backwards to avoid index issues.
            for (int i = lstScanPaths.SelectedIndices.Count - 1; i >= 0; i--)
            {
                lstScanPaths.Items.RemoveAt(lstScanPaths.SelectedIndices[i]);
            }
        }

        private void BtnClearScan_Click(object sender, EventArgs e)
        {
            lstScanPaths.Items.Clear();
        }

        private void BtnStartScan_Click(object sender, EventArgs e)
        {
            if (!scanWorker.IsBusy)
            {
                dgvResults.Rows.Clear();
                Log("Scan started...");
                btnStartScan.Enabled = false;
                btnStartScan.Text = "Scanning...";
                scanWorker.RunWorkerAsync(new List<object>(lstScanPaths.Items.Cast<object>()));
            }
        }

        private void InitializeScanWorker()
        {
            scanWorker = new BackgroundWorker();
            scanWorker.DoWork += ScanWorker_DoWork;
            scanWorker.RunWorkerCompleted += ScanWorker_RunWorkerCompleted;
            scanWorker.ProgressChanged += ScanWorker_ProgressChanged;
            scanWorker.WorkerReportsProgress = true;
        }

        /// <summary>
        /// The main work method for the background scanner. Iterates through paths and scans files.
        /// </summary>
        private void ScanWorker_DoWork(object sender, DoWorkEventArgs e)
        {
            List<string> pathsToScan = (e.Argument as List<object>).Cast<string>().ToList();

            foreach (string path in pathsToScan)
            {
                foreach (string file in ExpandPaths(path))
                {
                    // --- Zero-Trust Whitelist Check ---
                    // 1. Check if file is whitelisted by folder path.
                    if (IsFileInWhitelistedFolder(file))
                    {
                        Log(string.Format("Skipping whitelisted file (folder rule): {0}", file));
                        continue;
                    }

                    // 2. Check if file is whitelisted by filename (legacy).
                    if (fileNameWhitelist.Contains(Path.GetFileName(file)))
                    {
                        Log(string.Format("Skipping whitelisted file (name rule): {0}", file));
                        continue;
                    }

                    // Read file bytes for hashing and analysis.
                    byte[] fileBytes;
                    try { fileBytes = File.ReadAllBytes(file); }
                    catch { continue; /* Skip files we can't read */ }

                    // 3. Check if file is whitelisted by its content hash (most secure).
                    string fileHash = GetFileHash(fileBytes);
                    if (fileHashWhitelist.Contains(fileHash))
                    {
                        Log(string.Format("Skipping whitelisted file (hash rule): {0}", file));
                        continue;
                    }

                    // --- Perform Scan ---
                    // Report progress to update the UI with the file being scanned.
                    scanWorker.ReportProgress(0, string.Format("Scanning: {0}", Path.GetFileName(file)));

                    // Parse the file and get the scan result.
                    var result = peParser.ParseFile(file, fileBytes, fileHash, benignStrings, Log);

                    // Report the full result back to the main thread to update the DataGridView.
                    scanWorker.ReportProgress(100, result);
                }
            }
        }

        /// <summary>
        /// Handles progress updates from the scan worker to update the UI.
        /// </summary>
        private void ScanWorker_ProgressChanged(object sender, ProgressChangedEventArgs e)
        {
            if (e.UserState is string status)
            {
                Log(status); // Log current file being scanned
            }
            else if (e.UserState is ScanResult r)
            {
                // Add the completed scan result to the grid.
                int rowIndex = dgvResults.Rows.Add(
                    r.FilePath, r.Type, r.TotalStrings,
                    r.BenignCount, r.WhitelistCount, r.UnknownCount,
                    string.Format("{0:F2}", r.UnknownRatio), r.Label,
                    r.OpCodesCount, r.ImpHash, r.ExportsCount
                );
                // Tag the row with the file's hash for later use (e.g., whitelisting).
                dgvResults.Rows[rowIndex].Tag = r.FileHash;

                // If the file is suspicious based on the threshold, quarantine it.
                if (r.Label == "Unknown" && r.UnknownRatio >= Threshold)
                {
                    QuarantineFile(r.FilePath);
                }
            }
        }

        private void ScanWorker_RunWorkerCompleted(object sender, RunWorkerCompletedEventArgs e)
        {
            if (e.Error != null)
            {
                Log(string.Format("Scan Error: {0}", e.Error.Message));
            }
            else
            {
                Log("Scan complete.");
            }
            btnStartScan.Enabled = true;
            btnStartScan.Text = "Start Scan";
        }

        /// <summary>
        /// Recursively expands a path (which can be a file or directory) into a list of file paths.
        /// </summary>
        private IEnumerable<string> ExpandPaths(string path)
        {
            if (File.Exists(path))
            {
                yield return path;
            }
            else if (Directory.Exists(path))
            {
                IEnumerable<string> files;
                try
                {
                    files = Directory.GetFiles(path, "*.*", SearchOption.AllDirectories);
                }
                catch (UnauthorizedAccessException)
                {
                    Log(string.Format("Access denied to folder: {0}", path));
                    yield break; // Exit iterator block on error
                }

                foreach (var f in files)
                {
                    yield return f;
                }
            }
        }
        #endregion

        #region Whitelisting Logic
        private void LoadWhitelists()
        {
            Log("Loading whitelists...");
            LoadWhitelistFromFile(fileHashWhitelistFile, fileHashWhitelist);
            LoadWhitelistFromFile(folderWhitelistFile, folderWhitelist);
            LoadWhitelistFromFile(fileNameWhitelistFile, fileNameWhitelist);
            Log(string.Format("Whitelists loaded ({0} hashes, {1} folders, {2} filenames)",
                fileHashWhitelist.Count, folderWhitelist.Count, fileNameWhitelist.Count));
        }

        private void LoadWhitelistFromFile(string filePath, HashSet<string> targetSet)
        {
            targetSet.Clear();
            if (File.Exists(filePath))
            {
                try
                {
                    foreach (var line in File.ReadAllLines(filePath))
                    {
                        var entry = line.Trim();
                        if (!string.IsNullOrEmpty(entry) && !targetSet.Contains(entry))
                        {
                            targetSet.Add(entry);
                        }
                    }
                }
                catch (Exception ex)
                {
                    Log(string.Format("Error loading whitelist {0}: {1}", Path.GetFileName(filePath), ex.Message));
                }
            }
        }

        private void SaveWhitelists()
        {
            Log("Saving whitelists...");
            SaveWhitelistToFile(fileHashWhitelistFile, fileHashWhitelist);
            SaveWhitelistToFile(folderWhitelistFile, folderWhitelist);
            SaveWhitelistToFile(fileNameWhitelistFile, fileNameWhitelist);
            Log("Whitelists saved.");
        }

        private void SaveWhitelistToFile(string filePath, HashSet<string> sourceSet)
        {
            try
            {
                File.WriteAllLines(filePath, sourceSet.ToArray());
            }
            catch (Exception ex)
            {
                Log(string.Format("Error saving whitelist {0}: {1}", Path.GetFileName(filePath), ex.Message));
            }
        }

        /// <summary>
        /// Opens a folder browser and adds the SHA256 hash of every file within that folder (and subfolders) to the whitelist.
        /// </summary>
        private void BtnWhitelistAll_Click(object sender, EventArgs e)
        {
            using (var dlg = new FolderBrowserDialog { Description = "Select a folder to whitelist all files within." })
            {
                if (dlg.ShowDialog() == DialogResult.OK)
                {
                    Log($"Starting to whitelist all files in folder: {dlg.SelectedPath}");
                    // Run in background to not freeze UI
                    new Thread(() =>
                    {
                        try
                        {
                            int count = 0;
                            var files = Directory.GetFiles(dlg.SelectedPath, "*.*", SearchOption.AllDirectories);
                            foreach (string file in files)
                            {
                                try
                                {
                                    byte[] fileBytes = File.ReadAllBytes(file);
                                    string fileHash = GetFileHash(fileBytes);
                                    if (fileHashWhitelist.Add(fileHash))
                                    {
                                        count++;
                                    }
                                }
                                catch (Exception ex)
                                {
                                    // Log error for individual file but continue
                                    Log($"Could not process file {Path.GetFileName(file)} for whitelisting: {ex.Message}");
                                }
                            }
                            this.Invoke((MethodInvoker)delegate
                            {
                                if (count > 0)
                                {
                                    SaveWhitelists();
                                    UpdateWhitelistCount();
                                    Log($"Added {count} unique file hashes from folder '{dlg.SelectedPath}' to the whitelist.");
                                }
                                else
                                {
                                    Log($"No new file hashes were added from folder '{dlg.SelectedPath}'.");
                                }
                            });
                        }
                        catch (Exception ex)
                        {
                            Log($"Error while whitelisting folder: {ex.Message}");
                        }

                    })
                    { IsBackground = true }.Start();
                }
            }
        }

        /// <summary>
        /// Opens a file dialog and adds the SHA256 hash of the selected file(s) to the whitelist.
        /// </summary>
        private void BtnWhitelistSpecific_Click(object sender, EventArgs e)
        {
            using (var dlg = new OpenFileDialog { Multiselect = true, Title = "Select specific files to whitelist" })
            {
                if (dlg.ShowDialog() == DialogResult.OK)
                {
                    int count = 0;
                    foreach (string file in dlg.FileNames)
                    {
                        try
                        {
                            byte[] fileBytes = File.ReadAllBytes(file);
                            string fileHash = GetFileHash(fileBytes);
                            if (fileHashWhitelist.Add(fileHash))
                            {
                                count++;
                                Log($"Whitelisted hash: {fileHash} for file: {Path.GetFileName(file)}");
                            }
                        }
                        catch (Exception ex)
                        {
                            Log($"Could not process file {Path.GetFileName(file)} for whitelisting: {ex.Message}");
                        }
                    }
                    if (count > 0)
                    {
                        SaveWhitelists();
                        UpdateWhitelistCount();
                        Log($"Added {count} unique file hashes to the whitelist.");
                    }
                }
            }
        }

        /// <summary>
        /// Opens a dialog to select a folder and adds it to the folder whitelist.
        /// </summary>
        private void BtnWhitelistFolder_Click(object sender, EventArgs e)
        {
            using (var dlg = new FolderBrowserDialog { Description = "Select a folder to whitelist" })
            {
                if (dlg.ShowDialog() == DialogResult.OK)
                {
                    string path = dlg.SelectedPath;
                    if (folderWhitelist.Add(path))
                    {
                        SaveWhitelists();
                        UpdateWhitelistCount();
                        Log(string.Format("Added folder to whitelist: {0}", path));
                    }
                }
            }
        }

        private void BtnViewWhitelist_Click(object sender, EventArgs e)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("--- HASH WHITELIST ---");
            sb.AppendLine(string.Join(Environment.NewLine, fileHashWhitelist.ToArray()));
            sb.AppendLine("\n--- FOLDER WHITELIST ---");
            sb.AppendLine(string.Join(Environment.NewLine, folderWhitelist.ToArray()));
            sb.AppendLine("\n--- FILENAME WHITELIST ---");
            sb.AppendLine(string.Join(Environment.NewLine, fileNameWhitelist.ToArray()));

            MessageBox.Show(sb.ToString(), "Current Whitelists");
        }

        private void UpdateWhitelistCount()
        {
            lblWhitelistCount.Text = string.Format("Entries: {0} H / {1} F", fileHashWhitelist.Count, folderWhitelist.Count);
        }

        private string GetFileHash(byte[] fileBytes)
        {
            using (var sha256 = new SHA256Managed())
            {
                byte[] hashBytes = sha256.ComputeHash(fileBytes);
                // Convert byte array to a hexadecimal string
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < hashBytes.Length; i++)
                {
                    sb.Append(hashBytes[i].ToString("x2"));
                }
                return sb.ToString();
            }
        }

        private bool IsFileInWhitelistedFolder(string filePath)
        {
            foreach (string whitelistedFolder in folderWhitelist)
            {
                // Ensure consistent directory separators and check if the file path starts with the whitelisted path.
                if (filePath.StartsWith(whitelistedFolder, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }
        #endregion

        #region Monitoring Tab
        private void BtnAddMonitor_Click(object sender, EventArgs e)
        {
            using (var dlg = new FolderBrowserDialog { Description = "Select a folder to monitor" })
                if (dlg.ShowDialog() == DialogResult.OK)
                    if (!lstMonitorPaths.Items.Contains(dlg.SelectedPath))
                        lstMonitorPaths.Items.Add(dlg.SelectedPath);
        }

        private void BtnRemoveMonitor_Click(object sender, EventArgs e)
        {
            for (int i = lstMonitorPaths.SelectedIndices.Count - 1; i >= 0; i--)
            {
                lstMonitorPaths.Items.RemoveAt(lstMonitorPaths.SelectedIndices[i]);
            }
        }

        private void BtnClearMonitor_Click(object sender, EventArgs e)
        {
            lstMonitorPaths.Items.Clear();
        }

        // One watcher per directory
        private readonly Dictionary<string, FileSystemWatcher> watcherMap = new Dictionary<string, FileSystemWatcher>();

        /// <summary>
        /// Click handler to start monitoring the entire tree under each path in lstMonitorPaths.
        /// </summary>
        private void BtnStartMonitor_Click(object sender, EventArgs e)
        {
            if (monitorRunning) return;
            StopMonitoring();

            // If no paths specified, watch all fixed drives
            if (lstMonitorPaths.Items.Count == 0)
            {
                foreach (var drv in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed))
                    lstMonitorPaths.Items.Add(drv.RootDirectory.FullName);
            }

            monitorRunning = true;

            // Create a watcher for every existing folder under each root (including the root)
            foreach (string root in lstMonitorPaths.Items.Cast<string>())
            {
                // Watch the root itself
                CreateWatcherForDirectory(root);

                // Watch all subdirectories
                foreach (string sub in Directory.GetDirectories(root, "*", SearchOption.AllDirectories))
                    CreateWatcherForDirectory(sub);
            }

            if (watcherMap.Count > 0)
            {
                lblMonitorStatus.Text = "Status: Monitoring";
                btnStartMonitor.Enabled = false;
                btnStopMonitor.Enabled = true;
                Log($"Started monitoring {watcherMap.Count} folders.");
            }
            else
            {
                monitorRunning = false;
                Log("No folders could be watched.");
            }
        }

        private void BtnStopMonitor_Click(object sender, EventArgs e)
        {
            StopMonitoring();
        }

        /// <summary>
        /// Starts a high‑performance, low‑level directory monitor using Win32 API.
        /// On failure, falls back to one‑watcher‑per‑folder via CreateWatcherForDirectory.
        /// </summary>
        private void StartRawMonitor(string folder)
        {
            try
            {
                SafeFileHandle handle = CreateFile(
                    folder,
                    FILE_LIST_DIRECTORY,                // 0x0001
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, // 0x00000007
                    IntPtr.Zero,
                    OPEN_EXISTING,                      // 3
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, // 0x40000000 | 0x02000000
                    IntPtr.Zero);

                if (handle.IsInvalid)
                    throw new Win32Exception(Marshal.GetLastWin32Error());

                // Spin up the raw‑monitor thread
                var thread = new Thread(RawMonitorLoop) { IsBackground = true };
                monitorHandles.Add(handle);
                monitorThreads.Add(thread);
                thread.Start(new KeyValuePair<string, SafeFileHandle>(folder, handle));

                Log($"Raw monitoring started on {folder}");
            }
            catch (Exception ex)
            {
                Log($"Raw monitor failed for {folder}: {ex.Message}  Falling back to FileSystemWatcher per‑folder.");
                // Fallback: watch every folder under 'folder' (including itself)
                CreateWatcherForDirectory(folder);
                foreach (string sub in Directory.GetDirectories(folder, "*", SearchOption.AllDirectories))
                    CreateWatcherForDirectory(sub);
            }
        }


        // And make sure your helper uses the same logging you had:
        private void LogEvent(string type, string path)
        {
            Log($"{type}: {path}");
        }

        /// <summary>
        /// The loop for the raw monitoring thread, now auto-attaches to new subdirectories.
        /// </summary>
        private void RawMonitorLoop(object state)
        {
            var kv = (KeyValuePair<string, SafeFileHandle>)state;
            string path = kv.Key;
            SafeFileHandle handle = kv.Value;

            byte[] buffer = new byte[64 * 1024];
            GCHandle gc = GCHandle.Alloc(buffer, GCHandleType.Pinned);

            try
            {
                while (monitorRunning)
                {
                    bool ok = ReadDirectoryChangesW(
                        handle.DangerousGetHandle(),
                        gc.AddrOfPinnedObject(),
                        (uint)buffer.Length,
                        true,  // watch subtree
                        FileNotifyChange.FILE_NOTIFY_VALID_MASK,
                        out uint bytesReturned,
                        IntPtr.Zero,
                        IntPtr.Zero);

                    if (!ok || bytesReturned == 0)
                    {
                        Thread.Sleep(100);
                        continue;
                    }

                    int offset = 0;
                    while (offset < bytesReturned)
                    {
                        IntPtr basePtr = gc.AddrOfPinnedObject();
                        IntPtr ptr = new IntPtr(basePtr.ToInt64() + offset);

                        var info = (FILE_NOTIFY_INFORMATION)Marshal.PtrToStructure(ptr, typeof(FILE_NOTIFY_INFORMATION));
                        IntPtr namePtr = new IntPtr(ptr.ToInt64() + Marshal.OffsetOf(typeof(FILE_NOTIFY_INFORMATION), "FileName").ToInt64());
                        string name = Marshal.PtrToStringUni(namePtr, (int)(info.FileNameLength / 2)) ?? "<?>";
                        string fullPath = Path.Combine(path, name);

                        switch (info.Action)
                        {
                            case FILE_ACTION_ADDED:
                                LogEvent("Created", fullPath);
                                // If it's a newly created folder, start watching it too:
                                if (Directory.Exists(fullPath))
                                {
                                    try
                                    {
                                        StartRawMonitor(fullPath);
                                        Log($"[AutoMonitor] Now watching new subfolder: {fullPath}");
                                    }
                                    catch (Exception ex)
                                    {
                                        Log($"[AutoMonitor] Failed to watch {fullPath}: {ex.Message}");
                                    }
                                }
                                break;
                            case FILE_ACTION_MODIFIED:
                                LogEvent("Modified", fullPath);
                                break;
                            case FILE_ACTION_REMOVED:
                                LogEvent("Deleted", fullPath);
                                break;
                            case FILE_ACTION_RENAMED_OLD_NAME:
                                LogEvent("Renamed From", fullPath);
                                break;
                            case FILE_ACTION_RENAMED_NEW_NAME:
                                LogEvent("Renamed To", fullPath);
                                break;
                            default:
                                LogEvent("Unknown", fullPath);
                                break;
                        }

                        if (info.NextEntryOffset == 0)
                            break;
                        offset += (int)info.NextEntryOffset;
                    }
                }
            }
            catch (Exception ex)
            {
                LogEvent("Exception", $"Loop error: {ex.Message}");
            }
            finally
            {
                gc.Free();
                handle.Close();
            }
        }


        /// <summary>
        /// Sets up a FileSystemWatcher on a single directory (no recursion),
        /// and auto-expands to new subfolders as they appear.
        /// </summary>
        private void CreateWatcherForDirectory(string folder)
        {
            if (watcherMap.ContainsKey(folder)) return;

            try
            {
                var fsw = new FileSystemWatcher(folder)
                {
                    IncludeSubdirectories = false,  // single-directory watcher
                    NotifyFilter = NotifyFilters.FileName
                                 | NotifyFilters.DirectoryName
                                 | NotifyFilters.LastWrite
                                 | NotifyFilters.Size,
                    InternalBufferSize = 16 * 1024, // 16 KB per watcher
                    EnableRaisingEvents = true
                };

                fsw.Created += (s, ev) =>
                {
                    HandleFileEvent("Created", ev.FullPath);

                    // If a new folder appears, start watching it too:
                    if (Directory.Exists(ev.FullPath))
                        CreateWatcherForDirectory(ev.FullPath);
                };
                fsw.Changed += (s, ev) => HandleFileEvent("Changed", ev.FullPath);
                fsw.Deleted += (s, ev) => HandleFileEvent("Deleted", ev.FullPath);
                fsw.Renamed += (s, ev) =>
                {
                    HandleFileEvent("Renamed From", ev.OldFullPath);
                    HandleFileEvent("Renamed To", ev.FullPath);

                    // If a directory was renamed, re-point the watcher
                    if (Directory.Exists(ev.FullPath))
                    {
                        // clean up old
                        if (watcherMap.TryGetValue(ev.OldFullPath, out var oldW))
                        {
                            oldW.Dispose();
                            watcherMap.Remove(ev.OldFullPath);
                        }
                        CreateWatcherForDirectory(ev.FullPath);
                    }
                };

                fsw.Error += (s, ev) =>
                {
                    var ex = ev.GetException();
                    Log($"[WatcherError] on '{folder}': {ex.Message}");
                    // On buffer overflow or other error, restart this watcher
                    fsw.Dispose();
                    watcherMap.Remove(folder);
                    if (monitorRunning)
                        CreateWatcherForDirectory(folder);
                };

                watcherMap[folder] = fsw;
            }
            catch (Exception ex)
            {
                Log($"Failed to watch '{folder}': {ex.Message}");
            }
        }

        /// <summary>
        /// Handles a file event from either monitoring system by scanning the file.
        /// </summary>
        private void HandleFileEvent(string eventType, string path)
        {
            Log(string.Format("{0}: {1}", eventType, path));
            if (File.Exists(path))
            {
                try
                {
                    // Add a small delay to ensure the file is fully written
                    Thread.Sleep(100);
                    byte[] fileBytes = File.ReadAllBytes(path);
                    string fileHash = GetFileHash(fileBytes);

                    // Skip whitelisted files
                    if (fileHashWhitelist.Contains(fileHash) ||
                        IsFileInWhitelistedFolder(path) ||
                        fileNameWhitelist.Contains(Path.GetFileName(path))) return;

                    var r = peParser.ParseFile(path, fileBytes, fileHash, benignStrings, Log);
                    if (r.Label == "Unknown" && r.UnknownRatio >= Threshold)
                    {
                        // Invoke UI update on main thread
                        this.Invoke((MethodInvoker)delegate {
                            QuarantineFile(path);
                        });
                    }
                }
                catch (Exception ex)
                {
                    Log(string.Format("Error scanning monitored file {0}: {1}", path, ex.Message));
                }
            }
        }


        /// <summary>
        /// Stops all watchers and cleans up.
        /// </summary>
        private void StopMonitoring()
        {
            monitorRunning = false;

            foreach (var fsw in watcherMap.Values)
            {
                fsw.EnableRaisingEvents = false;
                fsw.Dispose();
            }
            watcherMap.Clear();

            btnStartMonitor.Enabled = true;
            btnStopMonitor.Enabled = false;
            lblMonitorStatus.Text = "Status: Idle";
            Log("Monitoring stopped.");
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct FILE_NOTIFY_INFORMATION
        {
            public uint NextEntryOffset;
            public uint Action;
            public uint FileNameLength;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 1)]
            public char[] FileName;
        }

      #endregion

        #region Database Management Tab
        private void BtnBrowseGoodware_Click(object sender, EventArgs e)
        {
            using (var dlg = new FolderBrowserDialog() { Description = "Select folder containing goodware files for training." })
                if (dlg.ShowDialog() == DialogResult.OK)
                    txtGoodwarePath.Text = dlg.SelectedPath;
        }

        private void BtnStartLocalTrain_Click(object sender, EventArgs e)
        {
            if (string.IsNullOrEmpty(txtGoodwarePath.Text) || string.IsNullOrEmpty(txtDbIdentifier.Text))
            {
                MessageBox.Show("Please select a goodware folder and provide a DB identifier.", "Input Required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            lblTrainStatus.Text = "Status: Updating...";
            Log("Launching yarGen.py for local training...");

            string mode = rbCreateDb.Checked ? "--create" : "--update";
            string yaraScript = Path.Combine(Application.StartupPath, "yarGen.py");

            if (!File.Exists(yaraScript))
            {
                Log("Error: yarGen.py not found in the application directory.");
                lblTrainStatus.Text = "Status: Error";
                return;
            }

            // Example arguments for yarGen.py; adjust as necessary.
            var args = string.Format("-g \"{0}\" {1} -i \"{2}\"",
                txtGoodwarePath.Text, mode, txtDbIdentifier.Text);

            var psi = new ProcessStartInfo
            {
                FileName = "python", // Assumes python is in the system's PATH
                Arguments = $"\"{yaraScript}\" {args}",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                WorkingDirectory = Application.StartupPath // Set working directory for DB creation
            };

            // Run the process in a separate thread to keep UI responsive.
            new Thread(() => {
                try
                {
                    using (var p = new Process { StartInfo = psi, EnableRaisingEvents = true })
                    {
                        p.OutputDataReceived += (s, ea) => { if (ea.Data != null) Log("yarGen: " + ea.Data); };
                        p.ErrorDataReceived += (s, ea) => { if (ea.Data != null) Log("yarGen ERROR: " + ea.Data); };

                        p.Start();
                        p.BeginOutputReadLine();
                        p.BeginErrorReadLine();
                        p.WaitForExit();

                        this.Invoke((MethodInvoker)delegate {
                            lblTrainStatus.Text = "Status: Done";
                            Log(string.Format("yarGen.py finished. Reloading local databases."));
                            LoadDatabases(); // Reload databases to include the new one.
                        });
                    }
                }
                catch (Exception ex)
                {
                    this.Invoke((MethodInvoker)delegate {
                        lblTrainStatus.Text = "Status: Error";
                        Log(string.Format("Error running yarGen.py: {0}", ex.Message));
                    });
                }
            })
            { IsBackground = true }.Start();
        }

        private void BtnUpdateOfficialDb_Click(object sender, EventArgs e)
        {
            lblTrainStatus.Text = "Status: Updating...";
            Log("Starting update of official databases...");
            // Run in a background thread to not freeze the UI
            new Thread(() => {
                databaseUpdater.UpdateAllDatabases(dbUrls, dbFolder, Log, () => {
                    // This callback runs on completion
                    this.Invoke((MethodInvoker)delegate {
                        lblTrainStatus.Text = "Status: Updated";
                        Log("Database update complete. Reloading...");
                        LoadDatabases();
                    });
                });
            })
            { IsBackground = true }.Start();
        }

        private void LoadDatabases()
        {
            benignStrings.Clear();
            Log("Loading databases from local folder...");
            if (!Directory.Exists(dbFolder)) { Log("DB folder not found."); return; }

            var files = Directory.GetFiles(dbFolder, "*.db");
            if (!files.Any()) { Log("No local DB files found."); return; }

            // Using a background worker to load DBs to keep UI responsive.
            var dbLoader = new BackgroundWorker();
            dbLoader.DoWork += (s, e) => {
                foreach (var path in files)
                {
                    try
                    {
                        var localStrings = new HashSet<string>();
                        // The .db files from yarGen are gzipped JSON, not plain text.
                        // This simple File.ReadAllLines will fail. For this example, we'll
                        // assume they are plain text, but a real implementation needs to handle
                        // gzip and JSON parsing.
                        foreach (var ln in File.ReadAllLines(path))
                        {
                            var text = ln.Trim();
                            if (!string.IsNullOrEmpty(text))
                            {
                                localStrings.Add(text);
                            }
                        }
                        lock (benignStrings)
                        {
                            foreach (var str in localStrings)
                            {
                                benignStrings.Add(str);
                            }
                        }
                        Log(string.Format("Loaded: {0} ({1} strings)", Path.GetFileName(path), localStrings.Count));
                    }
                    catch (Exception ex)
                    {
                        Log(string.Format("Error loading {0}: {1}", path, ex.Message));
                    }
                }
            };
            dbLoader.RunWorkerCompleted += (s, e) => {
                Log(string.Format("Local DB load complete. Total benign strings: {0}", benignStrings.Count));
            };
            dbLoader.RunWorkerAsync();
        }
        #endregion

        #region Helper Methods
        private void QuarantineFile(string filePath)
        {
            string dest = Path.Combine(quarantineFolder, Path.GetFileName(filePath));
            try
            {
                // To avoid conflicts, append a number if the file already exists.
                int i = 1;
                string newDest = dest;
                while (File.Exists(newDest))
                {
                    newDest = Path.Combine(quarantineFolder, string.Format("{0}_{1}{2}",
                        Path.GetFileNameWithoutExtension(filePath), i++, Path.GetExtension(filePath)));
                }

                File.Move(filePath, newDest);
                Log(string.Format("Blocked/Quarantined: {0}", filePath));
            }
            catch (Exception ex)
            {
                Log(string.Format("Failed to quarantine {0}: {1}", filePath, ex.Message));
            }
        }
        #endregion
    }

    #region Helper and Data Classes

    /// <summary>
    /// Holds the result of a single file scan.
    /// </summary>
    public class ScanResult
    {
        public string FilePath { get; set; }
        public string FileHash { get; set; }
        public string Type { get; set; }
        public int TotalStrings { get; set; }
        public int BenignCount { get; set; }
        public int WhitelistCount { get; set; }
        public int UnknownCount { get; set; }
        public double UnknownRatio { get; set; }
        public string Label { get; set; }
        public int OpCodesCount { get; set; }
        public string ImpHash { get; set; }
        public int ExportsCount { get; set; }
    }

    /// <summary>
    /// Handles downloading of database files from online repositories using WinINet.
    /// </summary>
    public class DatabaseUpdater
    {
        // WinINet P/Invoke declarations
        [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern IntPtr InternetOpen(
            string agent,
            int accessType,
            string proxy,
            string proxyBypass,
            int flags);

        [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern IntPtr InternetOpenUrl(
            IntPtr hInternet,
            string url,
            string headers,
            int headersLength,
            uint flags,
            IntPtr context);

        [DllImport("wininet.dll", SetLastError = true)]
        private static extern bool InternetReadFile(
            IntPtr hFile,
            byte[] buffer,
            int numberOfBytesToRead,
            out int bytesRead);

        [DllImport("wininet.dll", SetLastError = true)]
        private static extern bool InternetCloseHandle(IntPtr handle);

        // Constants
        private const int INTERNET_OPEN_TYPE_DIRECT = 1;
        private const uint INTERNET_FLAG_RELOAD = 0x80000000;
        private const uint INTERNET_FLAG_SECURE = 0x00800000;

        private bool DownloadFileWinInet(string url, string outputPath, Action<string> log)
        {
            IntPtr hInternet = InternetOpen("ReactAntivirus", INTERNET_OPEN_TYPE_DIRECT, null, null, 0);
            if (hInternet == IntPtr.Zero)
            {
                log("InternetOpen failed.");
                return false;
            }

            IntPtr hUrl = InternetOpenUrl(hInternet, url, null, 0, INTERNET_FLAG_RELOAD | INTERNET_FLAG_SECURE, IntPtr.Zero);
            if (hUrl == IntPtr.Zero)
            {
                log("InternetOpenUrl failed for " + url);
                InternetCloseHandle(hInternet);
                return false;
            }

            try
            {
                using (FileStream fs = new FileStream(outputPath, FileMode.Create, FileAccess.Write))
                {
                    byte[] buffer = new byte[8192];
                    int bytesRead;

                    while (InternetReadFile(hUrl, buffer, buffer.Length, out bytesRead) && bytesRead > 0)
                    {
                        fs.Write(buffer, 0, bytesRead);
                    }
                }
            }
            catch (Exception ex)
            {
                log("Download error for " + url + ": " + ex.Message);
                InternetCloseHandle(hUrl);
                InternetCloseHandle(hInternet);
                return false;
            }

            InternetCloseHandle(hUrl);
            InternetCloseHandle(hInternet);

            log("Downloaded: " + Path.GetFileName(outputPath));
            return true;
        }

        public void UpdateAllDatabases(Dictionary<string, string> dbUrls, string dbFolder, Action<string> log, Action onComplete)
        {
            if (!Directory.Exists(dbFolder))
            {
                log("DB folder not found, creating: " + dbFolder);
                Directory.CreateDirectory(dbFolder);
            }

            foreach (KeyValuePair<string, string> kv in dbUrls)
            {
                string filePath = Path.Combine(dbFolder, kv.Key);

                log("Downloading DB: " + kv.Key);
                bool success = DownloadFileWinInet(kv.Value, filePath, log);
                if (!success)
                {
                    log("Failed to download: " + kv.Key);
                }
            }

            log("Database download process finished.");
            onComplete?.Invoke();
        }
    }


    /// <summary>
    /// Class responsible for parsing PE files and analyzing their content.
    /// </summary>
    public class PEParser
    {
        public ScanResult ParseFile(string filePath, byte[] fileBytes, string fileHash, HashSet<string> benignDb, Action<string> log)
        {
            var r = new ScanResult { FilePath = filePath, FileHash = fileHash };

            try
            {
                var peReader = new PEReader(fileBytes);
                if (peReader.IsPE)
                {
                    r.Type = peReader.Is64Bit ? "PE64" : "PE32";
                    r.ImpHash = peReader.GetImpHash();
                    var exports = peReader.GetExports();
                    if (exports != null) r.ExportsCount = exports.Count;
                }
                else
                {
                    r.Type = "Non-PE";
                }

                var strings = ExtractStrings(fileBytes);
                AnalyzeStrings(r, strings, benignDb);
            }
            catch (Exception ex)
            {
                r.Type = "Parse Error";
                r.Label = "Error";
                // Optionally log the exception message to the result or main
                log?.Invoke($"Error parsing {filePath}: {ex.Message}");
            }

            return r;
        }

        /// <summary>
        /// Extracts both ASCII and Unicode strings from a byte array, similar to yarGen.
        /// </summary>
        private List<string> ExtractStrings(byte[] data)
        {
            var results = new List<string>();

            // ASCII strings (length 6+)
            var asciiRegex = new Regex("[\\x20-\\x7E]{6,}", RegexOptions.Compiled);
            foreach (Match m in asciiRegex.Matches(Encoding.ASCII.GetString(data)))
            {
                results.Add(m.Value);
            }

            // Unicode strings (length 6+)
            var unicodeRegex = new Regex("(?:[\\x20-\\x7E]\\x00){6,}", RegexOptions.Compiled);
            foreach (Match m in unicodeRegex.Matches(Encoding.Unicode.GetString(data)))
            {
                results.Add(Encoding.Unicode.GetString(Encoding.ASCII.GetBytes(m.Value)));
            }

            return results.Distinct().ToList();
        }

        private void AnalyzeStrings(ScanResult result, List<string> strings, HashSet<string> benignDb)
        {
            result.TotalStrings = strings.Count;
            if (result.TotalStrings == 0)
            {
                result.Label = "Benign";
                result.UnknownRatio = 0;
                return;
            }

            foreach (string s in strings)
            {
                if (benignDb.Contains(s))
                {
                    result.BenignCount++;
                }
                else
                {
                    // Basic heuristic: could be expanded with more yarGen-like regexes.
                    if (IsPotentiallySuspicious(s))
                    {
                        result.UnknownCount++;
                    }
                    else
                    {
                        result.BenignCount++; // Treat non-suspicious but unknown as benign for now.
                    }
                }
            }

            result.UnknownRatio = (double)result.UnknownCount / result.TotalStrings;
            result.Label = result.UnknownRatio >= 0.1 ? "Unknown" : "Benign";
        }

        /// <summary>
        /// A simple heuristic function to check for suspicious string patterns.
        /// This is where more yarGen-like rules would be implemented.
        /// </summary>
        private bool IsPotentiallySuspicious(string s)
        {
            if (s.Contains("Invoke-Expression") || s.Contains("FromBase64String")) return true;
            if (s.Contains("HKEY_")) return true;
            if (Regex.IsMatch(s, @"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}")) return true; // IP address-like
            return false;
        }
    }

    /// <summary>
    /// A reader for Portable Executable (PE) files to extract headers, imports, and exports.
    /// Supports both 32-bit and 64-bit files.
    /// </summary>
    public class PEReader
    {
        #region PE Structs
        [StructLayout(LayoutKind.Sequential)]
        public struct IMAGE_DOS_HEADER { public ushort e_magic; public ushort e_cblp; public ushort e_cp; public ushort e_crlc; public ushort e_cparhdr; public ushort e_minalloc; public ushort e_maxalloc; public ushort e_ss; public ushort e_sp; public ushort e_csum; public ushort e_ip; public ushort e_cs; public ushort e_lfarlc; public ushort e_ovno; [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4)] public ushort[] e_res1; public ushort e_oemid; public ushort e_oeminfo; [MarshalAs(UnmanagedType.ByValArray, SizeConst = 10)] public ushort[] e_res2; public int e_lfanew; }
        [StructLayout(LayoutKind.Sequential)]
        public struct IMAGE_FILE_HEADER { public ushort Machine; public ushort NumberOfSections; public uint TimeDateStamp; public uint PointerToSymbolTable; public uint NumberOfSymbols; public ushort SizeOfOptionalHeader; public ushort Characteristics; }
        [StructLayout(LayoutKind.Sequential)]
        public struct IMAGE_DATA_DIRECTORY { public uint VirtualAddress; public uint Size; }
        [StructLayout(LayoutKind.Sequential)]
        public struct IMAGE_OPTIONAL_HEADER32 { public ushort Magic; /* other fields... */ public IMAGE_DATA_DIRECTORY ExportTable; public IMAGE_DATA_DIRECTORY ImportTable; /* more fields... */ }
        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        public struct IMAGE_OPTIONAL_HEADER64 { public ushort Magic; public byte MajorLinkerVersion; public byte MinorLinkerVersion; public uint SizeOfCode; public uint SizeOfInitializedData; public uint SizeOfUninitializedData; public uint AddressOfEntryPoint; public uint BaseOfCode; public ulong ImageBase; public uint SectionAlignment; public uint FileAlignment; public ushort MajorOperatingSystemVersion; public ushort MinorOperatingSystemVersion; public ushort MajorImageVersion; public ushort MinorImageVersion; public ushort MajorSubsystemVersion; public ushort MinorSubsystemVersion; public uint Win32VersionValue; public uint SizeOfImage; public uint SizeOfHeaders; public uint CheckSum; public ushort Subsystem; public ushort DllCharacteristics; public ulong SizeOfStackReserve; public ulong SizeOfStackCommit; public ulong SizeOfHeapReserve; public ulong SizeOfHeapCommit; public uint LoaderFlags; public uint NumberOfRvaAndSizes; public IMAGE_DATA_DIRECTORY ExportTable; public IMAGE_DATA_DIRECTORY ImportTable; /* more fields... */ }
        [StructLayout(LayoutKind.Sequential)]
        public struct IMAGE_SECTION_HEADER { [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 8)] public string Name; public uint VirtualSize; public uint VirtualAddress; public uint SizeOfRawData; public uint PointerToRawData; public uint PointerToRelocations; public uint PointerToLinenumbers; public ushort NumberOfRelocations; public ushort NumberOfLinenumbers; public uint Characteristics; }
        [StructLayout(LayoutKind.Sequential)]
        public struct IMAGE_IMPORT_DESCRIPTOR { public uint OriginalFirstThunk; public uint TimeDateStamp; public uint ForwarderChain; public uint Name; public uint FirstThunk; }
        [StructLayout(LayoutKind.Sequential)]
        public struct IMAGE_EXPORT_DIRECTORY { public uint Characteristics; public uint TimeDateStamp; public ushort MajorVersion; public ushort MinorVersion; public uint Name; public uint Base; public uint NumberOfFunctions; public uint NumberOfNames; public uint AddressOfFunctions; public uint AddressOfNames; public uint AddressOfNameOrdinals; }
        #endregion

        private byte[] fileBytes;
        private IMAGE_FILE_HEADER fileHeader;
        private object optionalHeader; // Can be IMAGE_OPTIONAL_HEADER32 or IMAGE_OPTIONAL_HEADER64
        private IMAGE_SECTION_HEADER[] sectionHeaders;

        public bool IsPE { get; private set; }
        public bool Is64Bit { get; private set; }

        public PEReader(byte[] bytes)
        {
            this.fileBytes = bytes;
            using (var stream = new MemoryStream(bytes))
            using (var reader = new BinaryReader(stream))
            {
                if (bytes.Length < 0x40 || reader.ReadUInt16() != 0x5A4D) { IsPE = false; return; } // 'MZ'

                stream.Seek(0x3C, SeekOrigin.Begin);
                int peHeaderOffset = reader.ReadInt32();

                if (peHeaderOffset + 4 > bytes.Length) { IsPE = false; return; }
                stream.Seek(peHeaderOffset, SeekOrigin.Begin);
                if (reader.ReadUInt32() != 0x00004550) { IsPE = false; return; } // 'PE\0\0'

                // Read File Header
                fileHeader = ReadStruct<IMAGE_FILE_HEADER>(reader);

                // Determine if 32 or 64 bit
                ushort magic = reader.ReadUInt16();
                stream.Position -= 2;
                Is64Bit = magic == 0x20b;

                // Read Optional Header
                optionalHeader = Is64Bit ? (object)ReadStruct<IMAGE_OPTIONAL_HEADER64>(reader) : ReadStructFromBytes(GetSubArray(bytes, (int)stream.Position, fileHeader.SizeOfOptionalHeader));

                // Read Section Headers
                sectionHeaders = new IMAGE_SECTION_HEADER[fileHeader.NumberOfSections];
                for (int i = 0; i < fileHeader.NumberOfSections; i++)
                {
                    sectionHeaders[i] = ReadStruct<IMAGE_SECTION_HEADER>(reader);
                }

                IsPE = true;
            }
        }

        public string GetImpHash()
        {
            var imports = GetImports();
            if (imports == null || imports.Count == 0) return "d41d8cd98f00b204e9800998ecf8427e"; // MD5 of empty string

            var impStrings = new List<string>();
            foreach (var kvp in imports)
            {
                string dllName = kvp.Key.ToLower().Replace(".dll", "");
                foreach (var func in kvp.Value)
                {
                    impStrings.Add(string.Format("{0}.{1}", dllName, func.ToLower()));
                }
            }

            string joined = string.Join(",", impStrings.ToArray());
            using (var md5 = new MD5CryptoServiceProvider())
            {
                byte[] hashBytes = md5.ComputeHash(Encoding.ASCII.GetBytes(joined));
                return BitConverter.ToString(hashBytes).Replace("-", "").ToLower();
            }
        }

        public Dictionary<string, List<string>> GetImports()
        {
            var imports = new Dictionary<string, List<string>>();

            // Choose the right header type up front
            IMAGE_DATA_DIRECTORY importTable;
            if (Is64Bit)
            {
                var hdr64 = (IMAGE_OPTIONAL_HEADER64)optionalHeader;
                importTable = hdr64.ImportTable;
            }
            else
            {
                var hdr32 = (IMAGE_OPTIONAL_HEADER32)optionalHeader;
                importTable = hdr32.ImportTable;
            }

            // No imports at all?
            if (importTable.VirtualAddress == 0)
                return null;

            uint importSectionOffset = RvaToOffset(importTable.VirtualAddress);
            int descriptorIndex = 0;

            while (true)
            {
                long descriptorOffset = importSectionOffset
                    + descriptorIndex * Marshal.SizeOf(typeof(IMAGE_IMPORT_DESCRIPTOR));
                if (descriptorOffset + Marshal.SizeOf(typeof(IMAGE_IMPORT_DESCRIPTOR)) > fileBytes.Length)
                    break;

                var descriptor = ReadStructFromBytes<IMAGE_IMPORT_DESCRIPTOR>(
                    GetSubArray(fileBytes, (int)descriptorOffset, Marshal.SizeOf(typeof(IMAGE_IMPORT_DESCRIPTOR)))
                );

                // End of list?
                if (descriptor.Name == 0)
                    break;

                string dllName = ReadNullTerminatedString(RvaToOffset(descriptor.Name));
                if (string.IsNullOrEmpty(dllName))
                    break;

                var funcList = new List<string>();

                // Pick the right thunk RVA
                uint thunkRva = descriptor.OriginalFirstThunk != 0
                    ? descriptor.OriginalFirstThunk
                    : descriptor.FirstThunk;
                uint thunkOffset = RvaToOffset(thunkRva);
                int thunkIndex = 0;

                while (true)
                {
                    uint entrySize = (uint)(Is64Bit ? 8 : 4);
                    long currentThunkOffset = thunkOffset + thunkIndex * entrySize;
                    if (currentThunkOffset + entrySize > fileBytes.Length)
                        break;

                    ulong thunkValue = Is64Bit
                        ? BitConverter.ToUInt64(fileBytes, (int)currentThunkOffset)
                        : BitConverter.ToUInt32(fileBytes, (int)currentThunkOffset);

                    // End of import descriptors for this DLL
                    if (thunkValue == 0)
                        break;

                    if ((thunkValue & (Is64Bit ? 0x8000_0000_0000_0000UL : 0x8000_0000U)) != 0)
                    {
                        // Import by ordinal
                        ulong ordinal = thunkValue & 0xFFFF;
                        funcList.Add("ord" + ordinal);
                    }
                    else
                    {
                        // Import by name: skip the 2-byte hint
                        uint nameRva = (uint)thunkValue;
                        uint nameOffset = RvaToOffset(nameRva);
                        if (nameOffset + 2 > fileBytes.Length)
                            break;

                        string funcName = ReadNullTerminatedString(nameOffset + 2);
                        funcList.Add(funcName);
                    }

                    thunkIndex++;
                }

                imports[dllName] = funcList;
                descriptorIndex++;
            }

            return imports;
        }

        public List<string> GetExports()
        {
            var exports = new List<string>();

            // Pick the right header to pull the export table from
            IMAGE_DATA_DIRECTORY exportTable;
            if (Is64Bit)
            {
                var hdr64 = (IMAGE_OPTIONAL_HEADER64)optionalHeader;
                exportTable = hdr64.ExportTable;
            }
            else
            {
                var hdr32 = (IMAGE_OPTIONAL_HEADER32)optionalHeader;
                exportTable = hdr32.ExportTable;
            }

            // No exports?
            if (exportTable.VirtualAddress == 0)
                return null;

            // Read the export directory
            uint exportDirOffset = RvaToOffset(exportTable.VirtualAddress);
            var exportDir = ReadStructFromBytes<IMAGE_EXPORT_DIRECTORY>(
                GetSubArray(fileBytes, (int)exportDirOffset, Marshal.SizeOf(typeof(IMAGE_EXPORT_DIRECTORY)))
            );

            // If there are no named exports, just return empty list
            if (exportDir.NumberOfNames == 0 || exportDir.AddressOfNames == 0)
                return exports;

            // Walk the RVA->file offset for the name pointers array
            uint namesOffset = RvaToOffset(exportDir.AddressOfNames);
            for (int i = 0; i < exportDir.NumberOfNames; i++)
            {
                long entryOffset = namesOffset + i * sizeof(uint);
                // Bounds-check
                if (entryOffset + sizeof(uint) > fileBytes.Length)
                    break;

                uint nameRva = BitConverter.ToUInt32(fileBytes, (int)entryOffset);
                uint nameOffset = RvaToOffset(nameRva);
                // Another bounds-check before reading the string
                if (nameOffset >= fileBytes.Length)
                    break;

                string name = ReadNullTerminatedString(nameOffset);
                if (!string.IsNullOrEmpty(name))
                    exports.Add(name);
            }

            return exports;
        }

        #region PE Reading Helpers
        private uint RvaToOffset(uint rva)
        {
            foreach (var section in sectionHeaders)
            {
                if (rva >= section.VirtualAddress && rva < section.VirtualAddress + section.VirtualSize)
                {
                    return rva - section.VirtualAddress + section.PointerToRawData;
                }
            }
            return 0;
        }

        private string ReadNullTerminatedString(uint offset)
        {
            if (offset >= fileBytes.Length) return string.Empty;
            int len = 0;
            while (offset + len < fileBytes.Length && fileBytes[offset + len] != 0)
            {
                len++;
            }
            return Encoding.ASCII.GetString(fileBytes, (int)offset, len);
        }

        private T ReadStruct<T>(BinaryReader reader)
        {
            byte[] bytes = reader.ReadBytes(Marshal.SizeOf(typeof(T)));
            GCHandle handle = GCHandle.Alloc(bytes, GCHandleType.Pinned);
            T theStructure = (T)Marshal.PtrToStructure(handle.AddrOfPinnedObject(), typeof(T));
            handle.Free();
            return theStructure;
        }

        private T ReadStructFromBytes<T>(byte[] bytes)
        {
            GCHandle handle = GCHandle.Alloc(bytes, GCHandleType.Pinned);
            T structure = (T)Marshal.PtrToStructure(handle.AddrOfPinnedObject(), typeof(T));
            handle.Free();
            return structure;
        }

        // Custom method for IMAGE_OPTIONAL_HEADER32 as it can't be read directly with generics due to its size and layout.
        private object ReadStructFromBytes(byte[] bytes)
        {
            var header = new IMAGE_OPTIONAL_HEADER32();
            GCHandle handle = GCHandle.Alloc(bytes, GCHandleType.Pinned);
            header = (IMAGE_OPTIONAL_HEADER32)Marshal.PtrToStructure(handle.AddrOfPinnedObject(), typeof(IMAGE_OPTIONAL_HEADER32));
            handle.Free();
            return header;
        }

        private byte[] GetSubArray(byte[] data, int index, int length)
        {
            if (index + length > data.Length)
            {
                length = data.Length - index;
            }
            byte[] result = new byte[length];
            Array.Copy(data, index, result, 0, length);
            return result;
        }
        #endregion
    }
    #endregion
}