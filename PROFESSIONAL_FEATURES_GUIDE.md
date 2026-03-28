# DNScope Dashboard - Professional Features Guide

## 🎯 Overview
DNScope is a professional DNS Tunnel Detection System with comprehensive reporting and analysis capabilities.

---

## 🔐 Authentication System

### Login Page Features
- **Secure Session-Based Authentication**
- **Beautiful Dark Theme UI** with glassmorphism effects
- **Animated Background** with pulsing gradients
- **Demo Credentials Display** for easy access

### Demo Credentials
```
Username: admin
Password: admin123

Alternative:
Username: user
Password: user123
```

### Access URL
- Login Page: `http://127.0.0.1:5000`
- Dashboard: `http://127.0.0.1:5000/dashboard` (requires login)

---

## 📊 Professional Reporting Features

### 1. **Export CSV Report** ✅ FULLY FUNCTIONAL
**Button:** "Export CSV" (Blue outline button with CSV icon)

**Features:**
- ✅ Complete data export with all DNS traffic logs
- ✅ Professional report structure with multiple sections
- ✅ Automatic timestamp in filename
- ✅ Success notification on export

**Report Sections:**
1. **Header Section**
   - Report title
   - Generation timestamp

2. **Summary Statistics**
   - Total Queries
   - Suspicious Queries
   - NXDOMAIN Count
   - Current QPM (Queries Per Minute)
   - Threat Detection Rate (%)

3. **Query Types Distribution**
   - Breakdown by DNS query type (A, AAAA, TXT, MX, etc.)
   - Count for each type

4. **Top Queried Domains**
   - Most frequently queried domains
   - Query count for each domain

5. **Detailed DNS Traffic Logs**
   - ID, Timestamp, Source IP, Destination IP
   - Query Type, Domain, Status
   - Entropy, Risk Score, Detection Reason

6. **Suspicious Queries Summary**
   - Filtered view of only suspicious queries
   - Detailed threat information

7. **Footer Section**
   - Report metadata
   - Total entries count

**File Format:**
- Filename: `DNScope_Report_YYYY-MM-DDTHH-MM-SS.csv`
- Encoding: UTF-8
- Properly escaped CSV format
- Compatible with Excel, Google Sheets, and all CSV readers

---

### 2. **Screenshot Capture** ✅ FULLY FUNCTIONAL
**Button:** "Screenshot" (Gray outline button with camera icon)

**Features:**
- ✅ High-quality dashboard capture (2x scale)
- ✅ Captures entire dashboard view including charts
- ✅ PNG format with transparent background support
- ✅ Automatic timestamp in filename
- ✅ Success notification on capture

**Output:**
- Filename: `DNScope_Dashboard_YYYY-MM-DDTHH-MM-SS.png`
- Format: PNG (High Quality, 2x resolution)
- Includes: All charts, stats, and recent alerts

**Use Cases:**
- Include in security reports
- Share dashboard status with team
- Document suspicious activity
- Create presentation materials

---

### 3. **PCAP File Upload** ✅ FULLY FUNCTIONAL
**Button:** "Upload PCAP" (Gray outline button with cloud upload icon)

**Features:**
- ✅ Offline DNS traffic analysis
- ✅ Support for multiple PCAP formats
- ✅ Automatic packet processing
- ✅ Real-time progress notifications
- ✅ Secure file handling with cleanup

**Supported Formats:**
- `.pcap` - Standard PCAP format
- `.pcapng` - PCAP Next Generation
- `.cap` - Capture files

**Process:**
1. Click "Upload PCAP" button
2. Select PCAP file from your computer
3. System processes DNS packets automatically
4. Dashboard updates with analyzed data
5. Notification shows packet count processed

**Use Cases:**
- Analyze historical DNS traffic
- Forensic analysis of captured traffic
- Batch processing of network captures
- Offline threat detection

---

## 🎮 Control Features

### 4. **Simulate Attack** ✅ FULLY FUNCTIONAL
**Button:** "Simulate Attack" (Orange button with bug icon)

**Features:**
- ✅ Generates realistic suspicious DNS queries
- ✅ Tests detection algorithms
- ✅ Immediate dashboard update
- ✅ Success notification

**What It Does:**
- Creates fake DNS tunneling attempts
- Triggers high entropy detection
- Generates long query names
- Updates statistics and charts
- Adds entries to logs table
- Shows popup alerts

**Use Cases:**
- Demo the detection system
- Test alert mechanisms
- Verify dashboard functionality
- Training and presentations

---

### 5. **Reset Data** ✅ FULLY FUNCTIONAL
**Button:** "Reset Data" (Red outline button with refresh icon)

**Features:**
- ✅ Clears all logs and statistics
- ✅ Confirmation dialog for safety
- ✅ Preserves system state (running/stopped)
- ✅ Success notification
- ✅ Immediate dashboard refresh

**What It Clears:**
- All DNS traffic logs
- Statistics counters
- Chart data
- Query history
- Domain counters

**Safety:**
- Requires user confirmation
- Cannot be undone
- Shows clear warning message

---

## 🚀 Real-Time Monitoring

### 6. **Start/Stop Monitoring**
**Buttons:** Located in sidebar footer

**Features:**
- ✅ Real-time DNS packet capture
- ✅ Live statistics updates
- ✅ Automatic chart updates (every 2 seconds)
- ✅ Visual status indicator
- ✅ System status display

**Status Indicators:**
- **Active:** Green pulsing dot, "System Active" text
- **Idle:** Gray dot, "System Idle" text

---

## 📈 Dashboard Features

### Statistics Cards
1. **Total Queries** - All DNS queries captured
2. **Current QPM** - Queries per minute
3. **Suspicious** - Detected threats
4. **NXDOMAIN** - Failed DNS lookups

### Charts
1. **Traffic Volume** - Line chart showing QPM over time
2. **Risk Distribution** - Doughnut chart (Low/Medium/High)
3. **Query Types** - Bar chart showing DNS query type distribution

### Live Logs Table
- Real-time DNS traffic display
- Filterable by status (All/Suspicious/High Entropy)
- Color-coded risk scores
- Detailed packet information

### Recent Security Alerts
- Last 3 suspicious activities
- Timestamp and domain information
- Detection reason display

---

## 🎨 Professional UI/UX

### Design Features
- ✅ Dark security-themed interface
- ✅ Glassmorphism effects
- ✅ Teal accent colors (#2dd4bf)
- ✅ Smooth animations and transitions
- ✅ Responsive layout
- ✅ Professional typography (Inter font)
- ✅ Icon-based navigation

### Notifications
- ✅ Toast-style popup notifications
- ✅ Success (green) and error (red) states
- ✅ Auto-dismiss after 3 seconds
- ✅ Smooth fade animations

### Real-Time Alerts
- ✅ Popup alerts for suspicious activity
- ✅ Non-intrusive design
- ✅ Auto-dismiss functionality
- ✅ Detailed threat information

---

## 🔧 Technical Specifications

### Backend (Flask)
- Python 3.x
- Flask web framework
- Session-based authentication
- RESTful API endpoints
- Scapy for packet analysis
- File upload handling

### Frontend
- Vanilla JavaScript (ES6+)
- Chart.js for visualizations
- html2canvas for screenshots
- Font Awesome icons
- Responsive CSS Grid

### Security
- Session management
- CSRF protection (via Flask)
- Input validation
- Secure file handling
- Password authentication

---

## 📝 API Endpoints

### Authentication
- `POST /api/login` - User login
- `POST /api/logout` - User logout

### Data Operations
- `GET /api/stats` - Get statistics
- `GET /api/logs` - Get DNS logs
- `POST /api/start` - Start monitoring
- `POST /api/stop` - Stop monitoring
- `POST /api/reset` - Reset all data
- `POST /api/simulate` - Simulate attack
- `POST /api/upload-pcap` - Upload PCAP file

---

## 🎯 Professional Use Cases

### 1. Security Operations Center (SOC)
- Real-time DNS threat monitoring
- Export reports for incident response
- Screenshot dashboard for shift handovers
- Analyze historical PCAP files

### 2. Network Forensics
- Upload captured traffic for analysis
- Generate detailed CSV reports
- Identify DNS tunneling attempts
- Document findings with screenshots

### 3. Security Training
- Simulate attacks for demonstrations
- Export data for analysis exercises
- Visual dashboard for presentations
- Real-time monitoring examples

### 4. Compliance Reporting
- Generate timestamped CSV reports
- Document security monitoring activities
- Capture dashboard screenshots for audits
- Maintain traffic analysis records

---

## 🚀 Quick Start Guide

1. **Start the Server**
   ```bash
   cd c:\Users\Thanusha\OneDrive\Desktop\DNScope\backend
   python app.py
   ```

2. **Access the Dashboard**
   - Open browser: `http://127.0.0.1:5000`
   - Login with: `admin` / `admin123`

3. **Start Monitoring**
   - Click "Start" button in sidebar
   - Watch real-time DNS traffic

4. **Test Features**
   - Click "Simulate Attack" to generate test data
   - Click "Export CSV" to download report
   - Click "Screenshot" to capture dashboard
   - Click "Upload PCAP" to analyze files

5. **Generate Reports**
   - Let system collect some data
   - Click "Export CSV" for detailed report
   - Click "Screenshot" for visual report
   - Share with your team!

---

## ✅ All Features Status

| Feature | Status | Description |
|---------|--------|-------------|
| Login Page | ✅ Working | Beautiful authentication |
| CSV Export | ✅ Working | Professional reports |
| Screenshot | ✅ Working | Dashboard capture |
| PCAP Upload | ✅ Working | Offline analysis |
| Simulate Attack | ✅ Working | Test data generation |
| Reset Data | ✅ Working | Clear all data |
| Real-time Monitoring | ✅ Working | Live DNS capture |
| Charts & Graphs | ✅ Working | Visual analytics |
| Notifications | ✅ Working | User feedback |
| Session Auth | ✅ Working | Secure access |

---

## 🎉 Summary

**DNScope is now a fully professional DNS Tunnel Detection System with:**
- ✅ Complete authentication system
- ✅ Professional CSV reporting
- ✅ Dashboard screenshot capture
- ✅ PCAP file upload and analysis
- ✅ Attack simulation for testing
- ✅ Data management controls
- ✅ Real-time monitoring
- ✅ Beautiful, modern UI
- ✅ Comprehensive notifications
- ✅ Production-ready features

**All report buttons are fully functional and professional!** 🚀
