namespace ReactAntivirus
{
    partial class Form1
    {
        private System.ComponentModel.IContainer components = null;
        private System.Windows.Forms.TabControl tabControl;
        private System.Windows.Forms.TabPage tabScan;
        private System.Windows.Forms.TabPage tabWhitelist;
        private System.Windows.Forms.TabPage tabMonitor;
        private System.Windows.Forms.TabPage tabDbMgmt;
        private System.Windows.Forms.TextBox txtLog;

        // Scan tab
        private System.Windows.Forms.ListBox lstScanPaths;
        private System.Windows.Forms.Button btnAddScanFile, btnAddScanFolder, btnRemoveScan, btnClearScan;
        private System.Windows.Forms.TrackBar trackThreshold;
        private System.Windows.Forms.Label lblThreshold;
        private System.Windows.Forms.Button btnStartScan;
        private System.Windows.Forms.DataGridView dgvResults;
        private System.Windows.Forms.Panel pnlScanActions, pnlScanSettings, pnlScanResults;
        private System.Windows.Forms.Label lblScanActions, lblScanSettings, lblScanResults;


        // Whitelist tab
        private System.Windows.Forms.Button btnWhitelistAll, btnWhitelistSpecific, btnViewWhitelist;
        private System.Windows.Forms.Label lblWhitelistCount;
        private System.Windows.Forms.Panel pnlWhitelistActions;
        private System.Windows.Forms.Label lblWhitelistActions;


        // Monitor tab
        private System.Windows.Forms.ListBox lstMonitorPaths;
        private System.Windows.Forms.Button btnAddMonitor, btnRemoveMonitor, btnClearMonitor;
        private System.Windows.Forms.Button btnStartMonitor, btnStopMonitor;
        private System.Windows.Forms.Label lblMonitorStatus;
        private System.Windows.Forms.Panel pnlMonitorPaths, pnlMonitorControls;
        private System.Windows.Forms.Label lblMonitorPath, lblMonitorControl;


        // DB tab
        private System.Windows.Forms.TextBox txtGoodwarePath;
        private System.Windows.Forms.Button btnBrowseGoodware;
        private System.Windows.Forms.RadioButton rbUpdateDb, rbCreateDb;
        private System.Windows.Forms.TextBox txtDbIdentifier;
        private System.Windows.Forms.Button btnStartLocalTrain, btnUpdateOfficialDb;
        private System.Windows.Forms.Label lblTrainStatus;
        private System.Windows.Forms.Panel pnlLocalDb, pnlOfficialDb;
        private System.Windows.Forms.Label lblLocalDb, lblOfficialDb;


        protected override void Dispose(bool disposing)
        {
            if (disposing && components != null) components.Dispose();
            base.Dispose(disposing);
        }

        private void InitializeComponent()
        {
            this.components = new System.ComponentModel.Container();
            this.tabControl = new System.Windows.Forms.TabControl();
            this.tabScan = new System.Windows.Forms.TabPage();
            this.tabWhitelist = new System.Windows.Forms.TabPage();
            this.tabMonitor = new System.Windows.Forms.TabPage();
            this.tabDbMgmt = new System.Windows.Forms.TabPage();
            this.txtLog = new System.Windows.Forms.TextBox();

            // Scan tab controls
            this.lstScanPaths = new System.Windows.Forms.ListBox();
            this.btnAddScanFile = new System.Windows.Forms.Button();
            this.btnAddScanFolder = new System.Windows.Forms.Button();
            this.btnRemoveScan = new System.Windows.Forms.Button();
            this.btnClearScan = new System.Windows.Forms.Button();
            this.trackThreshold = new System.Windows.Forms.TrackBar();
            this.lblThreshold = new System.Windows.Forms.Label();
            this.btnStartScan = new System.Windows.Forms.Button();
            this.dgvResults = new System.Windows.Forms.DataGridView();
            this.pnlScanActions = new System.Windows.Forms.Panel();
            this.pnlScanSettings = new System.Windows.Forms.Panel();
            this.pnlScanResults = new System.Windows.Forms.Panel();
            this.lblScanActions = new System.Windows.Forms.Label();
            this.lblScanSettings = new System.Windows.Forms.Label();
            this.lblScanResults = new System.Windows.Forms.Label();


            // Whitelist tab controls
            this.btnWhitelistAll = new System.Windows.Forms.Button();
            this.btnWhitelistSpecific = new System.Windows.Forms.Button();
            this.btnViewWhitelist = new System.Windows.Forms.Button();
            this.lblWhitelistCount = new System.Windows.Forms.Label();
            this.pnlWhitelistActions = new System.Windows.Forms.Panel();
            this.lblWhitelistActions = new System.Windows.Forms.Label();

            // Monitor tab controls
            this.lstMonitorPaths = new System.Windows.Forms.ListBox();
            this.btnAddMonitor = new System.Windows.Forms.Button();
            this.btnRemoveMonitor = new System.Windows.Forms.Button();
            this.btnClearMonitor = new System.Windows.Forms.Button();
            this.btnStartMonitor = new System.Windows.Forms.Button();
            this.btnStopMonitor = new System.Windows.Forms.Button();
            this.lblMonitorStatus = new System.Windows.Forms.Label();
            this.pnlMonitorPaths = new System.Windows.Forms.Panel();
            this.pnlMonitorControls = new System.Windows.Forms.Panel();
            this.lblMonitorPath = new System.Windows.Forms.Label();
            this.lblMonitorControl = new System.Windows.Forms.Label();

            // DB tab controls
            this.txtGoodwarePath = new System.Windows.Forms.TextBox();
            this.btnBrowseGoodware = new System.Windows.Forms.Button();
            this.rbUpdateDb = new System.Windows.Forms.RadioButton();
            this.rbCreateDb = new System.Windows.Forms.RadioButton();
            this.txtDbIdentifier = new System.Windows.Forms.TextBox();
            this.btnStartLocalTrain = new System.Windows.Forms.Button();
            this.btnUpdateOfficialDb = new System.Windows.Forms.Button();
            this.lblTrainStatus = new System.Windows.Forms.Label();
            this.pnlLocalDb = new System.Windows.Forms.Panel();
            this.pnlOfficialDb = new System.Windows.Forms.Panel();
            this.lblLocalDb = new System.Windows.Forms.Label();
            this.lblOfficialDb = new System.Windows.Forms.Label();


            // 
            // tabControl
            // 
            this.tabControl.Controls.Add(this.tabScan);
            this.tabControl.Controls.Add(this.tabWhitelist);
            this.tabControl.Controls.Add(this.tabMonitor);
            this.tabControl.Controls.Add(this.tabDbMgmt);
            this.tabControl.Dock = System.Windows.Forms.DockStyle.Top;
            this.tabControl.Font = new System.Drawing.Font("Segoe UI", 9.75F, System.Drawing.FontStyle.Regular, System.Drawing.GraphicsUnit.Point, ((byte)(0)));
            this.tabControl.Location = new System.Drawing.Point(0, 0);
            this.tabControl.Name = "tabControl";
            this.tabControl.SelectedIndex = 0;
            this.tabControl.Size = new System.Drawing.Size(800, 500);

            // 
            // tabScan
            // 
            this.tabScan.Controls.Add(this.pnlScanActions);
            this.tabScan.Controls.Add(this.pnlScanSettings);
            this.tabScan.Controls.Add(this.pnlScanResults);
            this.tabScan.Location = new System.Drawing.Point(4, 26);
            this.tabScan.Name = "tabScan";
            this.tabScan.Padding = new System.Windows.Forms.Padding(10);
            this.tabScan.Size = new System.Drawing.Size(792, 470);
            this.tabScan.Text = "Scan & Analyze";
            this.tabScan.UseVisualStyleBackColor = true;

            // pnlScanActions
            this.pnlScanActions.BorderStyle = System.Windows.Forms.BorderStyle.FixedSingle;
            this.pnlScanActions.Controls.Add(this.lblScanActions);
            this.pnlScanActions.Controls.Add(this.lstScanPaths);
            this.pnlScanActions.Controls.Add(this.btnAddScanFile);
            this.pnlScanActions.Controls.Add(this.btnAddScanFolder);
            this.pnlScanActions.Controls.Add(this.btnRemoveScan);
            this.pnlScanActions.Controls.Add(this.btnClearScan);
            this.pnlScanActions.Location = new System.Drawing.Point(10, 10);
            this.pnlScanActions.Size = new System.Drawing.Size(380, 180);

            // lblScanActions
            this.lblScanActions.AutoSize = true;
            this.lblScanActions.Font = new System.Drawing.Font("Segoe UI", 12F, System.Drawing.FontStyle.Bold);
            this.lblScanActions.Location = new System.Drawing.Point(5, 5);
            this.lblScanActions.Text = "Scan Paths";

            // lstScanPaths
            this.lstScanPaths.FormattingEnabled = true;
            this.lstScanPaths.ItemHeight = 17;
            this.lstScanPaths.Location = new System.Drawing.Point(10, 30);
            this.lstScanPaths.Size = new System.Drawing.Size(250, 140);

            // btnAddScanFile, btnAddScanFolder, btnRemoveScan, btnClearScan
            this.btnAddScanFile.Location = new System.Drawing.Point(270, 30);
            this.btnAddScanFile.Text = "Add File";
            this.btnAddScanFolder.Location = new System.Drawing.Point(270, 65);
            this.btnAddScanFolder.Text = "Add Folder";
            this.btnRemoveScan.Location = new System.Drawing.Point(270, 100);
            this.btnRemoveScan.Text = "Remove";
            this.btnClearScan.Location = new System.Drawing.Point(270, 135);
            this.btnClearScan.Text = "Clear All";


            // pnlScanSettings
            this.pnlScanSettings.BorderStyle = System.Windows.Forms.BorderStyle.FixedSingle;
            this.pnlScanSettings.Controls.Add(this.lblScanSettings);
            this.pnlScanSettings.Controls.Add(this.trackThreshold);
            this.pnlScanSettings.Controls.Add(this.lblThreshold);
            this.pnlScanSettings.Controls.Add(this.btnStartScan);
            this.pnlScanSettings.Location = new System.Drawing.Point(400, 10);
            this.pnlScanSettings.Size = new System.Drawing.Size(380, 180);

            // lblScanSettings
            this.lblScanSettings.AutoSize = true;
            this.lblScanSettings.Font = new System.Drawing.Font("Segoe UI", 12F, System.Drawing.FontStyle.Bold);
            this.lblScanSettings.Location = new System.Drawing.Point(5, 5);
            this.lblScanSettings.Text = "Scan Configuration";

            // trackThreshold
            this.trackThreshold.Location = new System.Drawing.Point(10, 40);
            this.trackThreshold.Size = new System.Drawing.Size(360, 45);
            this.trackThreshold.Minimum = 0;
            this.trackThreshold.Maximum = 100;
            this.trackThreshold.Value = 20;

            // lblThreshold
            this.lblThreshold.Location = new System.Drawing.Point(10, 90);
            this.lblThreshold.Text = "Threshold: 0.90";

            // btnStartScan
            this.btnStartScan.Font = new System.Drawing.Font("Segoe UI", 10F, System.Drawing.FontStyle.Bold);
            this.btnStartScan.Location = new System.Drawing.Point(250, 130);
            this.btnStartScan.Size = new System.Drawing.Size(120, 35);
            this.btnStartScan.Text = "Start Scan";


            // pnlScanResults
            this.pnlScanResults.BorderStyle = System.Windows.Forms.BorderStyle.FixedSingle;
            this.pnlScanResults.Controls.Add(this.lblScanResults);
            this.pnlScanResults.Controls.Add(this.dgvResults);
            this.pnlScanResults.Location = new System.Drawing.Point(10, 200);
            this.pnlScanResults.Size = new System.Drawing.Size(770, 260);

            // lblScanResults
            this.lblScanResults.AutoSize = true;
            this.lblScanResults.Font = new System.Drawing.Font("Segoe UI", 12F, System.Drawing.FontStyle.Bold);
            this.lblScanResults.Location = new System.Drawing.Point(5, 5);
            this.lblScanResults.Text = "Scan Results";

            // dgvResults
            this.dgvResults.ColumnHeadersHeightSizeMode = System.Windows.Forms.DataGridViewColumnHeadersHeightSizeMode.AutoSize;
            this.dgvResults.Location = new System.Drawing.Point(10, 30);
            this.dgvResults.Size = new System.Drawing.Size(750, 220);
            this.dgvResults.ReadOnly = true;
            this.dgvResults.AllowUserToAddRows = false;

            // 
            // tabWhitelist
            // 
            this.tabWhitelist.Controls.Add(this.pnlWhitelistActions);
            this.tabWhitelist.Location = new System.Drawing.Point(4, 26);
            this.tabWhitelist.Name = "tabWhitelist";
            this.tabWhitelist.Padding = new System.Windows.Forms.Padding(10);
            this.tabWhitelist.Size = new System.Drawing.Size(792, 470);
            this.tabWhitelist.Text = "Whitelisting";
            this.tabWhitelist.UseVisualStyleBackColor = true;

            // pnlWhitelistActions
            this.pnlWhitelistActions.BorderStyle = System.Windows.Forms.BorderStyle.FixedSingle;
            this.pnlWhitelistActions.Controls.Add(this.lblWhitelistActions);
            this.pnlWhitelistActions.Controls.Add(this.btnWhitelistAll);
            this.pnlWhitelistActions.Controls.Add(this.btnWhitelistSpecific);
            this.pnlWhitelistActions.Controls.Add(this.btnViewWhitelist);
            this.pnlWhitelistActions.Controls.Add(this.lblWhitelistCount);
            this.pnlWhitelistActions.Location = new System.Drawing.Point(10, 10);
            this.pnlWhitelistActions.Size = new System.Drawing.Size(300, 200);

            // lblWhitelistActions
            this.lblWhitelistActions.AutoSize = true;
            this.lblWhitelistActions.Font = new System.Drawing.Font("Segoe UI", 12F, System.Drawing.FontStyle.Bold);
            this.lblWhitelistActions.Location = new System.Drawing.Point(5, 5);
            this.lblWhitelistActions.Text = "Whitelist Management";

            this.btnWhitelistAll.Location = new System.Drawing.Point(20, 40);
            this.btnWhitelistAll.Size = new System.Drawing.Size(260, 30);
            this.btnWhitelistAll.Text = "Whitelist Files in Folder";
            this.btnWhitelistSpecific.Location = new System.Drawing.Point(20, 80);
            this.btnWhitelistSpecific.Size = new System.Drawing.Size(260, 30);
            this.btnWhitelistSpecific.Text = "Whitelist Specific";
            this.btnViewWhitelist.Location = new System.Drawing.Point(20, 120);
            this.btnViewWhitelist.Size = new System.Drawing.Size(260, 30);
            this.btnViewWhitelist.Text = "View Whitelist";

            this.lblWhitelistCount.Location = new System.Drawing.Point(20, 160);
            this.lblWhitelistCount.Text = "Entries: 0";


            // 
            // tabMonitor
            // 
            this.tabMonitor.Controls.Add(this.pnlMonitorPaths);
            this.tabMonitor.Controls.Add(this.pnlMonitorControls);
            this.tabMonitor.Location = new System.Drawing.Point(4, 26);
            this.tabMonitor.Name = "tabMonitor";
            this.tabMonitor.Padding = new System.Windows.Forms.Padding(10);
            this.tabMonitor.Size = new System.Drawing.Size(792, 470);
            this.tabMonitor.Text = "System Monitor";
            this.tabMonitor.UseVisualStyleBackColor = true;

            this.pnlMonitorPaths.BorderStyle = System.Windows.Forms.BorderStyle.FixedSingle;
            this.pnlMonitorPaths.Controls.Add(this.lblMonitorPath);
            this.pnlMonitorPaths.Controls.Add(this.lstMonitorPaths);
            this.pnlMonitorPaths.Controls.Add(this.btnAddMonitor);
            this.pnlMonitorPaths.Controls.Add(this.btnRemoveMonitor);
            this.pnlMonitorPaths.Controls.Add(this.btnClearMonitor);
            this.pnlMonitorPaths.Location = new System.Drawing.Point(10, 10);
            this.pnlMonitorPaths.Size = new System.Drawing.Size(380, 180);

            this.lblMonitorPath.AutoSize = true;
            this.lblMonitorPath.Font = new System.Drawing.Font("Segoe UI", 12F, System.Drawing.FontStyle.Bold);
            this.lblMonitorPath.Location = new System.Drawing.Point(5, 5);
            this.lblMonitorPath.Text = "Monitored Paths";

            this.lstMonitorPaths.Location = new System.Drawing.Point(10, 30);
            this.lstMonitorPaths.Size = new System.Drawing.Size(250, 140);
            this.btnAddMonitor.Location = new System.Drawing.Point(270, 30);
            this.btnAddMonitor.Text = "Add Folder";
            this.btnRemoveMonitor.Location = new System.Drawing.Point(270, 70);
            this.btnRemoveMonitor.Text = "Remove";
            this.btnClearMonitor.Location = new System.Drawing.Point(270, 110);
            this.btnClearMonitor.Text = "Clear All";


            this.pnlMonitorControls.BorderStyle = System.Windows.Forms.BorderStyle.FixedSingle;
            this.pnlMonitorControls.Controls.Add(this.lblMonitorControl);
            this.pnlMonitorControls.Controls.Add(this.btnStartMonitor);
            this.pnlMonitorControls.Controls.Add(this.btnStopMonitor);
            this.pnlMonitorControls.Controls.Add(this.lblMonitorStatus);
            this.pnlMonitorControls.Location = new System.Drawing.Point(400, 10);
            this.pnlMonitorControls.Size = new System.Drawing.Size(380, 180);

            this.lblMonitorControl.AutoSize = true;
            this.lblMonitorControl.Font = new System.Drawing.Font("Segoe UI", 12F, System.Drawing.FontStyle.Bold);
            this.lblMonitorControl.Location = new System.Drawing.Point(5, 5);
            this.lblMonitorControl.Text = "Monitor Control";

            this.btnStartMonitor.Location = new System.Drawing.Point(20, 40);
            this.btnStartMonitor.Size = new System.Drawing.Size(150, 35);
            this.btnStartMonitor.Text = "Start Monitoring";
            this.btnStopMonitor.Location = new System.Drawing.Point(210, 40);
            this.btnStopMonitor.Size = new System.Drawing.Size(150, 35);
            this.btnStopMonitor.Text = "Stop Monitoring";

            this.lblMonitorStatus.Font = new System.Drawing.Font("Segoe UI", 10F);
            this.lblMonitorStatus.Location = new System.Drawing.Point(20, 90);
            this.lblMonitorStatus.Text = "Status: Idle";

            // 
            // tabDbMgmt
            // 
            this.tabDbMgmt.Controls.Add(this.pnlLocalDb);
            this.tabDbMgmt.Controls.Add(this.pnlOfficialDb);
            this.tabDbMgmt.Location = new System.Drawing.Point(4, 26);
            this.tabDbMgmt.Name = "tabDbMgmt";
            this.tabDbMgmt.Padding = new System.Windows.Forms.Padding(10);
            this.tabDbMgmt.Size = new System.Drawing.Size(792, 470);
            this.tabDbMgmt.Text = "Database Management";
            this.tabDbMgmt.UseVisualStyleBackColor = true;

            this.pnlLocalDb.BorderStyle = System.Windows.Forms.BorderStyle.FixedSingle;
            this.pnlLocalDb.Controls.Add(this.lblLocalDb);
            this.pnlLocalDb.Controls.Add(this.txtGoodwarePath);
            this.pnlLocalDb.Controls.Add(this.btnBrowseGoodware);
            this.pnlLocalDb.Controls.Add(this.rbUpdateDb);
            this.pnlLocalDb.Controls.Add(this.rbCreateDb);
            this.pnlLocalDb.Controls.Add(this.txtDbIdentifier);
            this.pnlLocalDb.Controls.Add(this.btnStartLocalTrain);
            this.pnlLocalDb.Controls.Add(this.lblTrainStatus);
            this.pnlLocalDb.Location = new System.Drawing.Point(10, 10);
            this.pnlLocalDb.Size = new System.Drawing.Size(500, 220);


            this.lblLocalDb.AutoSize = true;
            this.lblLocalDb.Font = new System.Drawing.Font("Segoe UI", 12F, System.Drawing.FontStyle.Bold);
            this.lblLocalDb.Location = new System.Drawing.Point(5, 5);
            this.lblLocalDb.Text = "Local Database Training";


            this.txtGoodwarePath.Location = new System.Drawing.Point(20, 40);
            this.txtGoodwarePath.Size = new System.Drawing.Size(350, 25);
            this.btnBrowseGoodware.Location = new System.Drawing.Point(380, 40);
            this.btnBrowseGoodware.Text = "Browse";

            this.rbUpdateDb.Location = new System.Drawing.Point(20, 80);
            this.rbUpdateDb.Text = "Update Existing";
            this.rbCreateDb.Location = new System.Drawing.Point(150, 80);
            this.rbCreateDb.Text = "Create New";

            this.txtDbIdentifier.Location = new System.Drawing.Point(20, 110);
            this.txtDbIdentifier.Size = new System.Drawing.Size(200, 25);

            this.btnStartLocalTrain.Location = new System.Drawing.Point(20, 150);
            this.btnStartLocalTrain.Size = new System.Drawing.Size(150, 35);
            this.btnStartLocalTrain.Text = "Start Local Training";

            this.lblTrainStatus.Location = new System.Drawing.Point(20, 190);
            this.lblTrainStatus.Text = "Status: Ready";


            this.pnlOfficialDb.BorderStyle = System.Windows.Forms.BorderStyle.FixedSingle;
            this.pnlOfficialDb.Controls.Add(this.lblOfficialDb);
            this.pnlOfficialDb.Controls.Add(this.btnUpdateOfficialDb);
            this.pnlOfficialDb.Location = new System.Drawing.Point(10, 240);
            this.pnlOfficialDb.Size = new System.Drawing.Size(500, 100);

            this.lblOfficialDb.AutoSize = true;
            this.lblOfficialDb.Font = new System.Drawing.Font("Segoe UI", 12F, System.Drawing.FontStyle.Bold);
            this.lblOfficialDb.Location = new System.Drawing.Point(5, 5);
            this.lblOfficialDb.Text = "Official Database";

            this.btnUpdateOfficialDb.Location = new System.Drawing.Point(20, 40);
            this.btnUpdateOfficialDb.Size = new System.Drawing.Size(250, 35);
            this.btnUpdateOfficialDb.Text = "Download/Update Official DBs";


            // 
            // txtLog
            // 
            this.txtLog.BackColor = System.Drawing.Color.FromArgb(((int)(((byte)(45)))), ((int)(((byte)(45)))), ((int)(((byte)(48)))));
            this.txtLog.Dock = System.Windows.Forms.DockStyle.Bottom;
            this.txtLog.Font = new System.Drawing.Font("Consolas", 9.75F, System.Drawing.FontStyle.Regular, System.Drawing.GraphicsUnit.Point, ((byte)(0)));
            this.txtLog.ForeColor = System.Drawing.Color.FromArgb(((int)(((byte)(224)))), ((int)(((byte)(224)))), ((int)(((byte)(224)))));
            this.txtLog.Location = new System.Drawing.Point(0, 520);
            this.txtLog.Multiline = true;
            this.txtLog.Name = "txtLog";
            this.txtLog.ReadOnly = true;
            this.txtLog.ScrollBars = System.Windows.Forms.ScrollBars.Vertical;
            this.txtLog.Size = new System.Drawing.Size(800, 200);

            // 
            // Form1
            // 
            this.AutoScaleDimensions = new System.Drawing.SizeF(6F, 13F);
            this.AutoScaleMode = System.Windows.Forms.AutoScaleMode.Font;
            this.BackColor = System.Drawing.Color.WhiteSmoke;
            this.ClientSize = new System.Drawing.Size(800, 720);
            this.Controls.Add(this.tabControl);
            this.Controls.Add(this.txtLog);
            this.Font = new System.Drawing.Font("Segoe UI", 8.25F, System.Drawing.FontStyle.Regular, System.Drawing.GraphicsUnit.Point, ((byte)(0)));
            this.Name = "Form1";
            this.Text = "ReactAntivirus";
            this.ResumeLayout(false);
            this.PerformLayout();
        }
    }
}