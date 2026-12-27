"""
SingularNIDS GUI - A graphical user interface for the SingularNIDS tool
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
import threading
import queue
import os
import datetime
import re
import json

import singular_nids as nids

# Messages from the capture thread to the window
log_queue = queue.Queue()
status_queue = queue.Queue()

# Colors for the console
class Colors:
    HEADER = "\033[95m"
    NORMAL = "\033[92m"
    WARNING = "\033[93m"
    ALERT = "\033[91m"
    RESET = "\033[0m"

    # Tkinter colors
    TK_HEADER = "#9370DB"  # Medium purple
    TK_NORMAL = "#32CD32"  # Lime green
    TK_WARNING = "#FFD700"  # Gold
    TK_ALERT = "#FF6347"   # Tomato red
    TK_BG = "#2E2E2E"      # Dark gray
    TK_FG = "#F0F0F0"      # Light gray
    TK_HIGHLIGHT = "#4B0082"  # Indigo

class SingularNidsGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("SingularNIDS - Network Intrusion Detection System")
        self.root.geometry("1200x800")
        self.root.configure(bg=Colors.TK_BG)

        # Initialize variables before building the widgets that use them
        self.capture_running = False
        self.stop_event = threading.Event()
        self.capture_thread = None
        self.verbose_mode = tk.BooleanVar(value=False)
        self.suspicious_count = 0
        self.normal_count = 0
        self.total_count = 0
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        # Apply a dark theme
        self.style = ttk.Style()
        self.style.theme_use('clam')
        self.style.configure("TFrame", background=Colors.TK_BG)
        self.style.configure("TLabel", background=Colors.TK_BG, foreground=Colors.TK_FG)
        self.style.configure("TButton", background=Colors.TK_HIGHLIGHT, foreground=Colors.TK_FG)
        self.style.configure("TCheckbutton", background=Colors.TK_BG, foreground=Colors.TK_FG)
        self.style.configure("TRadiobutton", background=Colors.TK_BG, foreground=Colors.TK_FG)

        self.create_widgets()
        self.create_menu()

        # Setup periodic functions
        self.update_log_display()
        self.update_status_display()

        # Get system network interfaces
        self.get_interfaces()
        self.load_settings()

    def create_menu(self):
        """Create application menu"""
        menubar = tk.Menu(self.root)

        # File menu
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="Open Capture File", command=self.open_capture_file)
        file_menu.add_command(label="Save Log", command=self.save_log)
        file_menu.add_command(label="Save Settings", command=self.save_settings)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.on_close)
        menubar.add_cascade(label="File", menu=file_menu)

        # View menu
        view_menu = tk.Menu(menubar, tearoff=0)
        view_menu.add_checkbutton(label="Verbose Mode", variable=self.verbose_mode)
        view_menu.add_command(label="Clear Log", command=self.clear_log)
        menubar.add_cascade(label="View", menu=view_menu)

        # Help menu
        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="About", command=self.show_about)
        help_menu.add_command(label="Help", command=self.show_help)
        menubar.add_cascade(label="Help", menu=help_menu)

        self.root.config(menu=menubar)

    def create_widgets(self):
        """Create all GUI widgets"""
        # Main container
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Top frame for controls
        top_frame = ttk.Frame(main_frame)
        top_frame.pack(fill=tk.X, pady=5)

        # Interface selection
        ttk.Label(top_frame, text="Network Interface:").pack(side=tk.LEFT, padx=5)
        self.interface_var = tk.StringVar()
        self.interface_combo = ttk.Combobox(top_frame, textvariable=self.interface_var, width=20)
        self.interface_combo.pack(side=tk.LEFT, padx=5)

        # Log file selection
        ttk.Label(top_frame, text="Log File:").pack(side=tk.LEFT, padx=5)
        self.log_file_var = tk.StringVar(value="singular_nids_gui_log.txt")
        ttk.Entry(top_frame, textvariable=self.log_file_var, width=20).pack(side=tk.LEFT, padx=5)
        ttk.Button(top_frame, text="Browse", command=self.browse_log_file).pack(side=tk.LEFT, padx=5)

        # Start/Stop button
        self.start_button = ttk.Button(top_frame, text="Start Capture", command=self.toggle_capture)
        self.start_button.pack(side=tk.LEFT, padx=15)

        # Verbose mode
        ttk.Checkbutton(top_frame, text="Verbose", variable=self.verbose_mode).pack(side=tk.LEFT, padx=5)

        # Status display
        status_frame = ttk.Frame(main_frame)
        status_frame.pack(fill=tk.X, pady=5)

        self.status_label = ttk.Label(status_frame, text="Status: Ready", font=("Arial", 10, "bold"))
        self.status_label.pack(side=tk.LEFT, padx=5)

        # Create counters
        counters_frame = ttk.Frame(status_frame)
        counters_frame.pack(side=tk.RIGHT, padx=5)

        self.total_label = ttk.Label(counters_frame, text="Total: 0")
        self.total_label.pack(side=tk.LEFT, padx=10)

        self.suspicious_label = ttk.Label(counters_frame, text="Suspicious: 0")
        self.suspicious_label.pack(side=tk.LEFT, padx=10)

        self.normal_label = ttk.Label(counters_frame, text="Normal: 0")
        self.normal_label.pack(side=tk.LEFT, padx=10)

        # Notebook for different views
        self.notebook = ttk.Notebook(main_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True, pady=5)

        # Console log tab
        log_frame = ttk.Frame(self.notebook)
        self.notebook.add(log_frame, text="Log")

        self.log_text = scrolledtext.ScrolledText(log_frame, bg=Colors.TK_BG, fg=Colors.TK_FG, font=("Courier New", 10))
        self.log_text.pack(fill=tk.BOTH, expand=True)
        self.log_text.config(state=tk.DISABLED)

        # Traffic summary tab
        summary_frame = ttk.Frame(self.notebook)
        self.notebook.add(summary_frame, text="Traffic Summary")

        # Create two panes for suspicious and normal traffic
        self.summary_panes = ttk.PanedWindow(summary_frame, orient=tk.VERTICAL)
        self.summary_panes.pack(fill=tk.BOTH, expand=True)

        # Suspicious traffic frame
        suspicious_frame = ttk.Frame(self.summary_panes)
        self.summary_panes.add(suspicious_frame, weight=1)

        ttk.Label(suspicious_frame, text="Suspicious Traffic", font=("Arial", 12, "bold"), foreground=Colors.TK_ALERT).pack(fill=tk.X, pady=5)

        # Suspicious traffic table
        self.suspicious_tree = ttk.Treeview(suspicious_frame, columns=("timestamp", "src_ip", "dst_ip", "protocol", "reason"), show="headings")
        self.suspicious_tree.heading("timestamp", text="Timestamp")
        self.suspicious_tree.heading("src_ip", text="Source IP")
        self.suspicious_tree.heading("dst_ip", text="Destination IP")
        self.suspicious_tree.heading("protocol", text="Protocol")
        self.suspicious_tree.heading("reason", text="Reason")

        self.suspicious_tree.column("timestamp", width=150)
        self.suspicious_tree.column("src_ip", width=120)
        self.suspicious_tree.column("dst_ip", width=120)
        self.suspicious_tree.column("protocol", width=80)
        self.suspicious_tree.column("reason", width=300)

        self.suspicious_tree.pack(fill=tk.BOTH, expand=True)

        # Normal traffic frame
        normal_frame = ttk.Frame(self.summary_panes)
        self.summary_panes.add(normal_frame, weight=1)

        ttk.Label(normal_frame, text="Normal Traffic", font=("Arial", 12, "bold"), foreground=Colors.TK_NORMAL).pack(fill=tk.X, pady=5)

        # Normal traffic table
        self.normal_tree = ttk.Treeview(normal_frame, columns=("timestamp", "src_ip", "dst_ip", "protocol"), show="headings")
        self.normal_tree.heading("timestamp", text="Timestamp")
        self.normal_tree.heading("src_ip", text="Source IP")
        self.normal_tree.heading("dst_ip", text="Destination IP")
        self.normal_tree.heading("protocol", text="Protocol")

        self.normal_tree.column("timestamp", width=150)
        self.normal_tree.column("src_ip", width=120)
        self.normal_tree.column("dst_ip", width=120)
        self.normal_tree.column("protocol", width=80)

        self.normal_tree.pack(fill=tk.BOTH, expand=True)

        # Statistics tab
        stats_frame = ttk.Frame(self.notebook)
        self.notebook.add(stats_frame, text="Statistics")

        # Create sections for different statistics
        ttk.Label(stats_frame, text="Network Traffic Statistics", font=("Arial", 14, "bold")).pack(pady=10)

        # Stats display
        self.stats_text = scrolledtext.ScrolledText(stats_frame, height=10, bg=Colors.TK_BG, fg=Colors.TK_FG)
        self.stats_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        self.stats_text.config(state=tk.DISABLED)

        # Bottom status bar
        self.status_bar = ttk.Label(main_frame, text="Ready", relief=tk.SUNKEN, anchor=tk.W)
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)

    def get_interfaces(self):
        """Get available network interfaces"""
        try:
            interfaces = nids.scapy.get_if_list()
        except Exception as e:
            interfaces = []
            self.log_message(f"Error getting interfaces: {e}", level="error")
        self.interface_combo['values'] = interfaces
        if interfaces:
            self.interface_combo.current(0)

    def open_capture_file(self):
        """Analyze a saved .pcap file"""
        if self.capture_running:
            messagebox.showinfo("SingularNIDS", "Stop the current capture first.")
            return
        path = filedialog.askopenfilename(filetypes=[("Capture files", "*.pcap *.pcapng"), ("All files", "*.*")])
        if path:
            self.start_capture(pcap_file=path)

    def browse_log_file(self):
        """Open file dialog to select log file"""
        file_path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("CSV files", "*.csv"), ("All files", "*.*")],
            initialfile=self.log_file_var.get()
        )
        if file_path:
            self.log_file_var.set(file_path)

    def toggle_capture(self):
        """Start or stop packet capture"""
        if self.capture_running:
            self.stop_event.set()
            self.status_label.config(text="Status: Stopping")
        else:
            self.start_capture()

    def start_capture(self, pcap_file=None):
        """Reset the display and start analyzing in a separate thread"""
        self.capture_running = True
        self.stop_event.clear()
        nids.reset_state()
        self.suspicious_count = self.normal_count = self.total_count = 0
        self.update_counters()
        self.suspicious_tree.delete(*self.suspicious_tree.get_children())
        self.normal_tree.delete(*self.normal_tree.get_children())

        source = os.path.basename(pcap_file) if pcap_file else self.interface_var.get()
        self.start_button.config(text="Stop Capture")
        self.status_label.config(text="Status: Analyzing")
        self.status_bar.config(text=f"Source: {source}")
        self.capture_thread = threading.Thread(
            target=self.run_capture,
            args=(self.interface_var.get(), self.log_file_var.get(), self.verbose_mode.get(), pcap_file),
            daemon=True
        )
        self.capture_thread.start()

    def run_capture(self, interface, log_file, verbose, pcap_file=None):
        """Run the detector in a separate thread and send results to the window"""
        def on_packet(packet):
            result = nids.analyze_packet(packet)
            if not result:
                return
            nids.log_packet(result, log_file)
            route = f"{result['src_ip'] or 'Unknown'} → {result['dst_ip'] or 'Unknown'} ({result['protocol'] or 'Unknown'})"
            if result['suspicious']:
                status_queue.put(("add_suspicious", result))
                log_queue.put((f"{result['timestamp']} [ALERT] {route} - {', '.join(result['reason'])}", "alert"))
            else:
                status_queue.put(("add_normal", result))
                if verbose:
                    log_queue.put((f"{result['timestamp']} [NORMAL] {route}", "normal"))

        try:
            log_dir = os.path.dirname(log_file)
            if log_dir:
                os.makedirs(log_dir, exist_ok=True)
            nids.start_log(log_file)
            log_queue.put((f"Analyzing {pcap_file or 'interface ' + interface}", "info"))

            source = {'offline': pcap_file} if pcap_file else {'iface': interface or None}
            sniffer = nids.scapy.AsyncSniffer(prn=on_packet, store=False, **source)
            sniffer.start()
            while sniffer.thread.is_alive() and not self.stop_event.wait(0.2):
                pass
            if sniffer.thread.is_alive():
                sniffer.stop()
            if getattr(sniffer, 'exception', None):
                raise sniffer.exception
        except Exception as e:
            log_queue.put((f"Capture error: {e}. Live capture needs administrator or root rights.", "error"))
        finally:
            log_queue.put(("Finished", "info"))
            status_queue.put(("finished", None))

    def update_log_display(self):
        """Update the log display with queued messages"""
        while not log_queue.empty():
            message, level = log_queue.get()
            self.log_message(message, level)

        # Schedule next update
        self.root.after(100, self.update_log_display)

    def update_status_display(self):
        """Update status displays and statistics"""
        changed = False
        while not status_queue.empty():
            cmd, data = status_queue.get()
            changed = True
            if cmd == "add_suspicious":
                self.total_count += 1
                self.suspicious_count += 1
                self.add_suspicious_entry(data)
            elif cmd == "add_normal":
                self.total_count += 1
                self.normal_count += 1
                self.add_normal_entry(data)
            elif cmd == "finished":
                self.capture_running = False
                self.start_button.config(text="Start Capture")
                self.status_label.config(text="Status: Finished")
        if changed:
            self.update_counters()
            self.update_statistics()

        # Schedule next update
        self.root.after(100, self.update_status_display)

    def update_counters(self):
        """Update counter displays"""
        self.total_label.config(text=f"Total: {self.total_count}")
        self.suspicious_label.config(text=f"Suspicious: {self.suspicious_count}")
        self.normal_label.config(text=f"Normal: {self.normal_count}")

    def update_statistics(self):
        """Update the statistics display"""
        if self.total_count == 0:
            return

        # Calculate percentages
        suspicious_pct = (self.suspicious_count / self.total_count) * 100 if self.total_count > 0 else 0
        normal_pct = (self.normal_count / self.total_count) * 100 if self.total_count > 0 else 0

        # Update stats text
        self.stats_text.config(state=tk.NORMAL)
        self.stats_text.delete(1.0, tk.END)

        top_sources = "\n".join(f"{ip:<20} {count} packets" for ip, count in nids.source_counts.copy().most_common(5))
        stats_text = f"""Traffic Statistics:
----------------------------------
Total packets captured: {self.total_count}
Suspicious packets:     {self.suspicious_count} ({suspicious_pct:.2f}%)
Normal packets:         {self.normal_count} ({normal_pct:.2f}%)

Top Source IPs:
----------------------------------
{top_sources}
"""
        self.stats_text.insert(tk.END, stats_text)
        self.stats_text.config(state=tk.DISABLED)

    def add_suspicious_entry(self, data):
        """Add an entry to the suspicious traffic tree"""
        # Limit to most recent 100 entries
        children = self.suspicious_tree.get_children()
        if len(children) >= 100:
            self.suspicious_tree.delete(children[0])

        # Add new entry
        self.suspicious_tree.insert(
            "", tk.END,
            values=(
                data['timestamp'],
                data['src_ip'] or "Unknown",
                data['dst_ip'] or "Unknown",
                data['protocol'] or "Unknown",
                ', '.join(data['reason']) if data['reason'] else "Unknown"
            )
        )

        # Auto-scroll to bottom
        self.suspicious_tree.yview_moveto(1)

    def add_normal_entry(self, data):
        """Add an entry to the normal traffic tree"""
        # Only add if verbose mode is on
        if not self.verbose_mode.get():
            return

        # Limit to most recent 100 entries
        children = self.normal_tree.get_children()
        if len(children) >= 100:
            self.normal_tree.delete(children[0])

        # Add new entry
        self.normal_tree.insert(
            "", tk.END,
            values=(
                data['timestamp'],
                data['src_ip'] or "Unknown",
                data['dst_ip'] or "Unknown",
                data['protocol'] or "Unknown"
            )
        )

        # Auto-scroll to bottom
        self.normal_tree.yview_moveto(1)

    def log_message(self, message, level="info"):
        """Add a message to the log display with appropriate formatting"""
        self.log_text.config(state=tk.NORMAL)

        # Apply color formatting based on message level
        if level == "info":
            tag = "info"
            color = Colors.TK_FG
        elif level == "alert":
            tag = "alert"
            color = Colors.TK_ALERT
        elif level == "normal":
            tag = "normal"
            color = Colors.TK_NORMAL
        elif level == "warning":
            tag = "warning"
            color = Colors.TK_WARNING
        elif level == "error":
            tag = "error"
            color = Colors.TK_ALERT
        else:
            tag = "default"
            color = Colors.TK_FG

        # Create tag if it doesn't exist
        if tag not in self.log_text.tag_names():
            self.log_text.tag_configure(tag, foreground=color)

        # Add message with timestamp if not already included
        if not re.match(r'^\d{4}-\d{2}-\d{2}', message):
            timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            full_message = f"{timestamp} - {message}\n"
        else:
            full_message = f"{message}\n"

        self.log_text.insert(tk.END, full_message, tag)
        self.log_text.see(tk.END)  # Auto-scroll to bottom
        self.log_text.config(state=tk.DISABLED)

    def save_log(self):
        """Save the current log to a file"""
        file_path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            initialfile="singular_nids_console_log.txt"
        )
        if file_path:
            try:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(self.log_text.get(1.0, tk.END))
                self.log_message(f"Log saved to {file_path}", "info")
            except Exception as e:
                self.log_message(f"Error saving log: {str(e)}", "error")

    def clear_log(self):
        """Clear the log display"""
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete(1.0, tk.END)
        self.log_text.config(state=tk.DISABLED)
        self.log_message("Log cleared", "info")

    def load_settings(self):
        """Load saved settings"""
        settings_file = "singular_nids_gui_settings.json"

        try:
            if os.path.exists(settings_file):
                with open(settings_file, 'r') as f:
                    settings = json.load(f)

                    if 'log_file' in settings:
                        self.log_file_var.set(settings['log_file'])
                    if 'verbose' in settings:
                        self.verbose_mode.set(settings['verbose'])
                    if 'interface' in settings and settings['interface'] in self.interface_combo['values']:
                        self.interface_var.set(settings['interface'])
        except Exception as e:
            self.log_message(f"Error loading settings: {str(e)}", "warning")

    def save_settings(self):
        """Save current settings"""
        settings_file = "singular_nids_gui_settings.json"

        settings = {
            'log_file': self.log_file_var.get(),
            'verbose': self.verbose_mode.get(),
            'interface': self.interface_var.get()
        }

        try:
            with open(settings_file, 'w') as f:
                json.dump(settings, f)
            self.log_message("Settings saved", "info")
        except Exception as e:
            self.log_message(f"Error saving settings: {str(e)}", "error")

    def show_about(self):
        """Show about dialog"""
        about_text = """
SingularNIDS GUI v2.0

A graphical interface for the SingularNIDS
Hybrid Network Intrusion Detection System.

This tool monitors network traffic in real-time,
analyzes it for suspicious activity, and alerts
the user to potential security threats.

© 2025 SingularNIDS Project
"""
        messagebox.showinfo("About SingularNIDS", about_text)

    def show_help(self):
        """Show help dialog"""
        help_text = """
SingularNIDS GUI Help

- Start/Stop Capture: Click to begin or end packet capture
- Network Interface: Select the network interface to monitor
- Log File: Choose where to save the packet capture log
- Verbose Mode: Toggle to show all traffic (including normal)

Tabs:
- Log: Real-time console log of all detected traffic
- Traffic Summary: Tables of suspicious and normal traffic
- Statistics: Overall statistics about the captured traffic

Color coding:
- Red: Suspicious/alert traffic
- Green: Normal traffic
- Yellow: Warnings
"""
        messagebox.showinfo("SingularNIDS Help", help_text)

    def on_close(self):
        """Stop any capture and close the window"""
        self.stop_event.set()
        if self.capture_thread:
            self.capture_thread.join(timeout=2)
        self.root.destroy()


def main():
    root = tk.Tk()
    SingularNidsGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
