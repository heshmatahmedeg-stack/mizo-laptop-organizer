using System.Diagnostics;
using System.IO;
using System.Management;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Input;
using Microsoft.Win32;

namespace HeshmatAI;

public partial class MainWindow : Window
{
    private string _folder = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
    private List<string> _clipboard = new();
    private bool _cut;
    private List<(string dst, string src, bool wasCopy)> _lastUndo = new(); // تراجع آخر عملية كاملة بكل عناصرها
    private List<(string from, string to)> _lastOrganize = new();
    private int _homeGen;
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(60) };
    private static string DataDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "HESHmatAI");
    private static string LogFile => Path.Combine(DataDir, "operations.log");
    private string _page = "home";
    // إعدادات محفوظة: الوضع البسيط (5 أقسام). مدير الملفات بصلاحيات كاملة فوراً بقرار أبو أحمد 2026-12-18،
    // خلافاً لاعتراض المجلس وترتيب كيستو (حماية ونسخ قبل صلاحيات واسعة) — الضمانات الأخرى كلها باقية.
    private static string SettingsFile => Path.Combine(DataDir, "settings.json");
    private static string CacheFile => Path.Combine(DataDir, "last-reading.json");
    private static string BackupDoneFile => Path.Combine(DataDir, "backup-done.txt");
    private bool _simpleMode = true;
    private int _aiDailyCap = 50; // سقف إنفاق: حد يومي لنداءات الذكاء الاصطناعي (ملاحظة Claude)
    private bool BackupDone => File.Exists(BackupDoneFile);
    private void LoadSettings()
    {
        try
        {
            if (!File.Exists(SettingsFile)) return;
            using var doc = JsonDocument.Parse(File.ReadAllText(SettingsFile));
            if (doc.RootElement.TryGetProperty("simpleMode", out var a)) _simpleMode = a.GetBoolean();
            if (doc.RootElement.TryGetProperty("aiDailyCap", out var c)) _aiDailyCap = Math.Clamp(c.GetInt32(), 1, 1000);
        }
        catch { }
    }
    private void SaveSettings()
    {
        try { File.WriteAllText(SettingsFile, JsonSerializer.Serialize(new { simpleMode = _simpleMode, aiDailyCap = _aiDailyCap })); } catch { }
    }

    public MainWindow()
    {
        InitializeComponent();
        Directory.CreateDirectory(DataDir);
        LoadSettings();
        BuildNav();
        KeyDown += (_, e) =>
        {
            if (e.Key == Key.K && (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
            {
                e.Handled = true;
                ShowCommandPalette();
            }
        };
        ShowHome();
    }

    private void BuildNav()
    {
        Nav.Children.Clear();
        // الوضع البسيط: 5 أقسام واضحة بس (ملاحظة Gemini). المتقدم: الكل.
        AddNav("🏠 الرئيسية", ShowHome);
        AddNav("🗂️ مدير الملفات", ShowFiles);
        if (!_simpleMode) AddNav("🖥️ جهازي بالكامل", ShowDevice);
        if (!_simpleMode) AddNav("📚 مكتبة البرامج والألعاب", ShowApps);
        AddNav("🤖 مركز الذكاء الاصطناعي والمجلس", ShowCouncil);
        AddNav("🛡️ الحماية والنسخ الاحتياطي", ShowProtection);
        AddNav("🔄 التحديثات", ShowUpdates);
        if (!_simpleMode) AddNav("⚙️ الإعدادات", ShowSettings);
        AddNav(_simpleMode ? "🔀 الوضع المتقدم (كل الأقسام)" : "🔀 الوضع البسيط (5 أقسام)", () =>
        {
            _simpleMode = !_simpleMode; SaveSettings(); BuildNav();
            if (_simpleMode && _page is "device" or "apps" or "settings") ShowHome();
        });
        AddNav("⌨️ أوامر سريعة Ctrl+K", ShowCommandPalette);
    }
    // ---------- لوحة الأوامر السريعة Ctrl+K ----------
    private void ShowCommandPalette()
    {
        var commands = new List<(string name, Action run)>
        {
            ("🏠 الرئيسية", ShowHome),
            ("🗂️ مدير الملفات", ShowFiles),
            ("🔍 فحص أكبر الملفات والمكررات", () => { ShowFiles(); Scan(); }),
            ("🧹 تنظيم المجلد الحالي بضغطة واحدة", () => { ShowFiles(); Organize(); }),
            ("🖥️ جهازي بالكامل", ShowDevice),
            ("📚 مكتبة البرامج والألعاب", ShowApps),
            ("🤖 مركز الذكاء الاصطناعي والمجلس", ShowCouncil),
            ("🛡️ الحماية والنسخ الاحتياطي", ShowProtection),
            ("🛡️ افتح الحماية والنسخ الاحتياطي", ShowProtection),
            ("🔄 في تحديث؟", ShowUpdates),
            ("⚙️ الإعدادات", ShowSettings),
            ("🪟 Windows Update", () => Process.Start(new ProcessStartInfo("ms-settings:windowsupdate") { UseShellExecute = true })),
        };
        var win = new Window
        {
            Title = "أوامر سريعة — اكتب وابحث ودوس Enter",
            Width = 560, Height = 460, Owner = this,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            FlowDirection = FlowDirection.RightToLeft,
            Background = new SolidColorBrush(Color.FromRgb(0x12, 0x14, 0x17)),
            Foreground = Brushes.White, FontFamily = new FontFamily("Segoe UI"), FontSize = 16
        };
        var panel = new StackPanel { Margin = new Thickness(16) };
        var box = new TextBox { FontSize = 18, Margin = new Thickness(0, 0, 0, 10) };
        var list = new ListBox { Height = 330 };
        void Fill(string q)
        {
            list.Items.Clear();
            var visible = _simpleMode
                ? commands.Where(c => !c.name.Contains("جهازي بالكامل") && !c.name.Contains("مكتبة البرامج") && !c.name.Contains("الإعدادات"))
                : commands;
            foreach (var c in visible.Where(c => c.name.Contains(q, StringComparison.OrdinalIgnoreCase)))
                list.Items.Add(new ListBoxItem { Content = c.name, Tag = c.run });
            if (list.Items.Count > 0) list.SelectedIndex = 0;
        }
        void RunSelected()
        {
            if (list.SelectedItem is ListBoxItem i && i.Tag is Action run)
            {
                win.Close();
                try { run(); } catch (Exception ex) { MessageBox.Show(ex.Message, "حصلت مشكلة"); }
            }
        }
        box.TextChanged += (_, _) => Fill(box.Text.Trim());
        box.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) RunSelected();
            else if (e.Key == Key.Escape) win.Close();
            else if (e.Key == Key.Down && list.Items.Count > 0) { list.SelectedIndex = Math.Min(list.SelectedIndex + 1, list.Items.Count - 1); e.Handled = true; }
            else if (e.Key == Key.Up && list.Items.Count > 0) { list.SelectedIndex = Math.Max(list.SelectedIndex - 1, 0); e.Handled = true; }
        };
        list.MouseDoubleClick += (_, _) => RunSelected();
        panel.Children.Add(box);
        panel.Children.Add(list);
        win.Content = panel;
        Fill("");
        win.Loaded += (_, _) => box.Focus();
        win.ShowDialog();
    }
    private void AddNav(string title, Action show)
    {
        var b = new Button { Content = title, HorizontalContentAlignment = HorizontalAlignment.Right, Background = Brushes.Transparent, Foreground = Brushes.White };
        b.Click += (_, _) => show();
        Nav.Children.Add(b);
    }
    private void Title(string t) { Content.Children.Clear(); Content.Children.Add(new TextBlock { Text = t, FontSize = 30, FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 16) }); }
    private Border Card(UIElement child) => new() { Background = new SolidColorBrush(Color.FromRgb(0x1C, 0x1F, 0x24)), BorderBrush = new SolidColorBrush(Color.FromRgb(0x2A, 0x2E, 0x35)), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(12), Padding = new Thickness(16), Margin = new Thickness(0, 0, 0, 12), Child = child };
    private static TextBlock Txt(string t, double size = 15, bool bold = false) => new() { Text = t, FontSize = size, FontWeight = bold ? FontWeights.Bold : FontWeights.Normal, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 2, 0, 2) };
    private Button Btn(string t, Action a) { var b = new Button { Content = t }; b.Click += (_, _) => { try { a(); } catch (Exception ex) { MessageBox.Show(ex.Message, "حصلت مشكلة"); } }; return b; }
    private static string Gb(long bytes) => $"{bytes / 1073741824.0:0.0} جيجا";
    private static bool Confirm(string msg) => MessageBox.Show(msg, "تأكيد", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes;
    private static void Log(string msg) { try { File.AppendAllText(LogFile, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {msg}\n"); } catch { } }

    // ---------- الرئيسية ----------
    private void ShowHome()
    {
        _page = "home";
        Title("🏠 الرئيسية");
        // عرض فوري من آخر قراءة حقيقية محفوظة، والتحديث في الخلفية — من غير "جاري التحميل" (ملاحظة Gemini)
        var cached = LoadCache();
        if (cached != null) RenderHome(cached.Value.drives, cached.Value.ramTotal, cached.Value.ramFree, $"🕐 آخر قراءة معروفة {cached.Value.at:yyyy-MM-dd HH:mm} — بيحدّث في الخلفية دلوقتي");
        else RenderHome(ReadDrives(), 0, 0, "🕐 أول قراءة من الجهاز دلوقتي");
        var gen = ++_homeGen;
        _ = Task.Run(() =>
        {
            try
            {
                var drives = ReadDrives();
                var (total, free) = Ram();
                if (total <= 0 && cached != null) { total = cached.Value.ramTotal; free = cached.Value.ramFree; }
                if (gen == _homeGen) SaveCache(drives, total, free);
                Dispatcher.Invoke(() =>
                {
                    if (_page == "home" && gen == _homeGen) { Title("🏠 الرئيسية"); RenderHome(drives, total, free, $"✅ قراءة حقيقية من الجهاز {DateTime.Now:yyyy-MM-dd HH:mm}"); }
                });
            }
            catch { }
        });
    }
    private static List<(string name, long total, long free)> ReadDrives() =>
        DriveInfo.GetDrives().Where(d => d.IsReady).Select(d => (d.Name, d.TotalSize, d.TotalFreeSpace)).ToList();
    private void SaveCache(List<(string name, long total, long free)> drives, long ramTotal, long ramFree)
    {
        try
        {
            File.WriteAllText(CacheFile, JsonSerializer.Serialize(new
            {
                at = DateTime.Now,
                drives = drives.Select(d => new { d.name, d.total, d.free }),
                ramTotal,
                ramFree
            }));
        }
        catch { }
    }
    private (List<(string name, long total, long free)> drives, long ramTotal, long ramFree, DateTime at)? LoadCache()
    {
        try
        {
            if (!File.Exists(CacheFile)) return null;
            using var doc = JsonDocument.Parse(File.ReadAllText(CacheFile));
            var r = doc.RootElement;
            var drives = r.GetProperty("drives").EnumerateArray()
                .Select(d => (d.GetProperty("name").GetString() ?? "", d.GetProperty("total").GetInt64(), d.GetProperty("free").GetInt64())).ToList();
            return (drives, r.GetProperty("ramTotal").GetInt64(), r.GetProperty("ramFree").GetInt64(), r.GetProperty("at").GetDateTime());
        }
        catch { return null; }
    }
    private void RenderHome(List<(string name, long total, long free)> drives, long ramTotal, long ramFree, string label)
    {
        Content.Children.Add(Txt(label));
        foreach (var d in drives)
        {
            long used = d.total - d.free;
            var sp = new StackPanel();
            sp.Children.Add(Txt($"💾 قرص {d.name} — ممتلئ {used * 100.0 / d.total:0}%", 20, true));
            sp.Children.Add(new ProgressBar { Value = used * 100.0 / d.total, Maximum = 100, Height = 14, Foreground = new SolidColorBrush(Color.FromRgb(0x06, 0xB6, 0xD4)) });
            sp.Children.Add(Txt($"الفاضي {Gb(d.free)} من أصل {Gb(d.total)}"));
            Content.Children.Add(Card(sp));
        }
        var ram = new StackPanel();
        ram.Children.Add(Txt(ramTotal > 0 ? $"🧠 الرام الظاهرة {Gb(ramTotal)} — الفاضي دلوقتي {Gb(ramFree)}" : "🧠 الرام: القراءة بتتحدث في الخلفية", 20, true));
        ram.Children.Add(Txt("لو الرام الظاهرة أقل من المركّبة، جزء منها محجوز لكارت الشاشة المدمج في معالج Ryzen AI — ده طبيعي."));
        Content.Children.Add(Card(ram));
        var quick = new WrapPanel();
        quick.Children.Add(Btn("🗂️ افتح مدير الملفات", ShowFiles));
        quick.Children.Add(Btn("🤖 اتكلم مع المجلس", ShowCouncil));
        quick.Children.Add(Btn("🔄 في تحديث؟", ShowUpdates));
        quick.Children.Add(Btn("⌨️ أوامر سريعة Ctrl+K", ShowCommandPalette));
        Content.Children.Add(Card(quick));
    }
    private static (long, long) Ram()
    {
        try { using var s = new ManagementObjectSearcher("SELECT TotalVisibleMemorySize,FreePhysicalMemory FROM Win32_OperatingSystem"); foreach (ManagementObject o in s.Get()) return (Convert.ToInt64(o["TotalVisibleMemorySize"]) * 1024, Convert.ToInt64(o["FreePhysicalMemory"]) * 1024); } catch { }
        return (0, 0);
    }

    // ---------- مدير الملفات ----------
    private ListBox _fileList = new();
    private TextBox _pathBox = new();
    private void ShowFiles()
    {
        _page = "files";
        Title("🗂️ مدير الملفات — المنظم جوه اللوحة");
        Content.Children.Add(Txt("علّم على ملفات وانسخ/قص/الصق/غيّر الاسم/امسح لسلة المحذوفات. كل عملية حساسة بموافقتك الأول، ومفيش كتابة فوق ملف موجود، وملفات النظام محمية."));
        Content.Children.Add(Card(Txt("✅ صلاحيات كاملة فوراً بقرار أبو أحمد: قص ونقل ومسح وتغيير اسم من غير انتظار نسخ احتياطي. الضمانات باقية: خطة وموافقة صريحة بالأسماء قبل التنفيذ، المسح لسلة المحذوفات بس، ملفات النظام محمية، مفيش كتابة فوق موجود، وتراجع وسجل عمليات.")));
        var places = new WrapPanel();
        foreach (var (name, path) in new[] { ("سطح المكتب", Environment.GetFolderPath(Environment.SpecialFolder.Desktop)), ("التنزيلات", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads")), ("المستندات", Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)), ("C:\\", "C:\\"), ("D:\\", "D:\\") })
            places.Children.Add(Btn(name, () => { _folder = path; RefreshFiles(); }));
        Content.Children.Add(Card(places));
        _pathBox = new TextBox { Text = _folder };
        Content.Children.Add(_pathBox);
        var ops = new WrapPanel();
        ops.Children.Add(Btn("📂 افتح المحدد", OpenSelected));
        ops.Children.Add(Btn("⬆️ المجلد اللي فوق", () => { var p = Directory.GetParent(_folder); if (p != null) { _folder = p.FullName; RefreshFiles(); } }));
        ops.Children.Add(Btn("📋 نسخ", () => SetClip(false)));
        ops.Children.Add(Btn("✂️ قص", () => SetClip(true)));
        ops.Children.Add(Btn("📌 لصق هنا", Paste));
        ops.Children.Add(Btn("✏️ تغيير الاسم", Rename));
        ops.Children.Add(Btn("📁 مجلد جديد", NewFolder));
        ops.Children.Add(Btn("🗑️ مسح لسلة المحذوفات", DeleteSelected));
        ops.Children.Add(Btn("↩️ تراجع", Undo));
        Content.Children.Add(Card(ops));
        var tools = new WrapPanel();
        tools.Children.Add(Btn("🧹 تنظيم المجلد بضغطة واحدة", Organize));
        tools.Children.Add(Btn("🔍 فحص أكبر الملفات والمكررات والمؤقتات", Scan));
        Content.Children.Add(Card(tools));
        _fileList = new ListBox { Height = 420, SelectionMode = SelectionMode.Extended };
        _fileList.MouseDoubleClick += (_, _) => OpenSelected();
        Content.Children.Add(_fileList);
        RefreshFiles();
    }
    private static string Kind(string p)
    {
        if (Directory.Exists(p)) return "📁 مجلد";
        return Path.GetExtension(p).ToLowerInvariant() switch
        {
            ".jpg" or ".jpeg" or ".png" or ".gif" or ".webp" => "🖼️ صورة",
            ".mp4" or ".mkv" or ".avi" or ".mov" => "🎬 فيديو",
            ".mp3" or ".wav" or ".ogg" => "🎵 صوت",
            ".pdf" or ".doc" or ".docx" or ".xls" or ".xlsx" or ".txt" => "📄 مستند",
            ".exe" or ".msi" => "⚙️ برنامج",
            ".zip" or ".rar" or ".7z" => "🗜️ مضغوط",
            _ => "📄 ملف"
        };
    }
    private void RefreshFiles()
    {
        _pathBox.Text = _folder;
        _fileList.Items.Clear();
        try
        {
            foreach (var p in Directory.GetDirectories(_folder).OrderBy(x => x)) _fileList.Items.Add(new ListBoxItem { Content = $"{Kind(p)}  {Path.GetFileName(p)}", Tag = p });
            foreach (var p in Directory.GetFiles(_folder).OrderBy(x => x)) _fileList.Items.Add(new ListBoxItem { Content = $"{Kind(p)}  {Path.GetFileName(p)}  ({Gb(new FileInfo(p).Length)})", Tag = p });
        }
        catch (Exception ex) { _fileList.Items.Add(ex.Message); }
    }
    private List<string> Selected() => _fileList.SelectedItems.OfType<ListBoxItem>().Select(i => i.Tag as string).Where(t => !string.IsNullOrEmpty(t)).Select(t => t!).ToList();
    private void OpenSelected()
    {
        var s = Selected(); if (s.Count == 0) return;
        if (Directory.Exists(s[0])) { _folder = s[0]; RefreshFiles(); }
        else Process.Start(new ProcessStartInfo(s[0]) { UseShellExecute = true });
    }
    private static bool Protected(string p)
    {
        var full = Path.GetFullPath(p).ToLowerInvariant();
        string[] roots = { @"c:\windows", @"c:\program files", @"c:\program files (x86)", @"c:\programdata", @"c:\$recycle.bin", @"c:\system volume information" };
        if (roots.Any(r => full == r || full.StartsWith(r + "\\"))) return true;
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).ToLowerInvariant();
        if (full == profile || full.Contains(@"\appdata\")) return true;
        return false;
    }
    private void SetClip(bool cut)
    {
        _clipboard = Selected(); _cut = cut; MessageBox.Show($"اتعلّم {_clipboard.Count} عنصر. روح للمجلد اللي عاوزه ودوس لصق هنا."); }
    private void Paste()
    {
        if (_clipboard.Count == 0) { MessageBox.Show("مفيش حاجة متعلمة للنسخ أو القص."); return; }
        if (Protected(_folder)) { MessageBox.Show("المجلد الوجهة محمي."); return; }
        if (_clipboard.Any(c => string.Equals(_folder, c, StringComparison.OrdinalIgnoreCase) || _folder.StartsWith(c + "\\", StringComparison.OrdinalIgnoreCase))) { MessageBox.Show("مش هينفع نسخ أو نقل مجلد جوه نفسه."); return; }
        // خطة صادقة: المحمي والموجود أصلاً بيخرجوا من الخطة قبل الموافقة وبيتقالوا بالاسم
        var plan = _clipboard.Where(c => !Protected(c)).Select(c => (src: c, dst: Path.Combine(_folder, Path.GetFileName(c)))).ToList();
        var skippedProtected = _clipboard.Where(Protected).Select(Path.GetFileName).ToList();
        var skippedExisting = plan.Where(x => File.Exists(x.dst) || Directory.Exists(x.dst)).Select(x => Path.GetFileName(x.src)).ToList();
        plan = plan.Where(x => !File.Exists(x.dst) && !Directory.Exists(x.dst)).ToList();
        if (plan.Count == 0) { MessageBox.Show("مفيش حاجة قابلة للتنفيذ: كل المحدد محمي أو موجود أصلاً في الوجهة."); return; }
        var planText = $"{(_cut ? "نقل" : "نسخ")} {plan.Count} عنصر إلى {_folder}؟\n" + string.Join("\n", plan.Select(x => Path.GetFileName(x.src)));
        if (skippedProtected.Count > 0) planText += "\n\n⛔ محمي ومش هيتنفذ: " + string.Join("، ", skippedProtected);
        if (skippedExisting.Count > 0) planText += "\n\n⚠️ موجود أصلاً ومش هنكتب فوقه: " + string.Join("، ", skippedExisting);
        if (!Confirm(planText)) return;
        _lastUndo.Clear();
        foreach (var (src, dst) in plan)
        {
            if (Directory.Exists(src)) { if (_cut) Directory.Move(src, dst); else CopyDir(src, dst); }
            else { if (_cut) File.Move(src, dst); else File.Copy(src, dst); }
            _lastUndo.Add((dst, src, !_cut)); Log($"{(_cut ? "نقل" : "نسخ")} {src} -> {dst}");
        }
        _clipboard.Clear(); RefreshFiles();
    }
    private static void CopyDir(string src, string dst) { Directory.CreateDirectory(dst); foreach (var f in Directory.GetFiles(src)) File.Copy(f, Path.Combine(dst, Path.GetFileName(f))); foreach (var d in Directory.GetDirectories(src)) CopyDir(d, Path.Combine(dst, Path.GetFileName(d))); }
    private static bool BadName(string name) => string.IsNullOrWhiteSpace(name) || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || name.Contains("..");
    private void Rename()
    {
        var s = Selected(); if (s.Count != 1) { MessageBox.Show("علّم على عنصر واحد بس."); return; }
        var name = Microsoft.VisualBasic.Interaction.InputBox("الاسم الجديد:", "تغيير الاسم", Path.GetFileName(s[0]));
        if (BadName(name) || name == Path.GetFileName(s[0])) { MessageBox.Show("الاسم مش صالح."); return; }
        if (Protected(s[0])) { MessageBox.Show("ده ملف نظام محمي."); return; }
        var dst = Path.Combine(_folder, name);
        if (File.Exists(dst) || Directory.Exists(dst)) { MessageBox.Show("الاسم موجود أصلاً."); return; }
        if (!Confirm($"تغيير اسم «{Path.GetFileName(s[0])}» إلى «{name}»؟")) return;
        if (Directory.Exists(s[0])) Directory.Move(s[0], dst); else File.Move(s[0], dst);
        _lastUndo = new() { (dst, s[0], false) }; Log($"إعادة تسمية {s[0]} -> {dst}"); RefreshFiles();
    }
    private void NewFolder()
    {
        var name = Microsoft.VisualBasic.Interaction.InputBox("اسم المجلد:", "مجلد جديد", "مجلد جديد");
        if (BadName(name)) { MessageBox.Show("الاسم مش صالح."); return; }
        if (Protected(_folder)) { MessageBox.Show("المجلد ده محمي."); return; }
        Directory.CreateDirectory(Path.Combine(_folder, name)); RefreshFiles();
    }
    private void DeleteSelected()
    {
        var s = Selected().Where(p => !Protected(p)).ToList();
        if (s.Count == 0) { MessageBox.Show("علّم على ملفات الأول (ملفات النظام محمية)."); return; }
        if (!Confirm($"مسح {s.Count} عنصر لسلة المحذوفات؟ تقدر ترجعهم من السلة.\n" + string.Join("\n", s.Select(Path.GetFileName)))) return;
        foreach (var p in s)
        {
            if (Directory.Exists(p)) Microsoft.VisualBasic.FileIO.FileSystem.DeleteDirectory(p, Microsoft.VisualBasic.FileIO.UIOption.OnlyErrorDialogs, Microsoft.VisualBasic.FileIO.RecycleOption.SendToRecycleBin);
            else Microsoft.VisualBasic.FileIO.FileSystem.DeleteFile(p, Microsoft.VisualBasic.FileIO.UIOption.OnlyErrorDialogs, Microsoft.VisualBasic.FileIO.RecycleOption.SendToRecycleBin);
            Log($"مسح لسلة المحذوفات {p}");
        }
        RefreshFiles();
    }
    private void Undo()
    {
        if (_lastOrganize.Count > 0)
        {
            if (!Confirm($"التراجع عن تنظيم {_lastOrganize.Count} ملف وإرجاعهم لمكانهم؟\n" + string.Join("\n", _lastOrganize.Select(x => Path.GetFileName(x.from))))) return;
            foreach (var (from, to) in _lastOrganize) { try { if (File.Exists(from) && !File.Exists(to)) File.Move(from, to); } catch { } }
            Log($"تراجع عن تنظيم {_lastOrganize.Count} ملف"); _lastOrganize.Clear(); RefreshFiles(); return;
        }
        if (_lastUndo.Count == 0) { MessageBox.Show("مفيش عملية للتراجع."); return; }
        if (!Confirm($"التراجع عن آخر عملية ({_lastUndo.Count} عنصر)؟\n" + string.Join("\n", _lastUndo.Select(x => Path.GetFileName(x.dst))))) return;
        foreach (var (dst, src, wasCopy) in _lastUndo)
        {
            try
            {
                if (wasCopy)
                { // تراجع النسخ = مسح النسخة لسلة المحذوفات، الأصل ما بيتمسش
                    if (Directory.Exists(dst)) Microsoft.VisualBasic.FileIO.FileSystem.DeleteDirectory(dst, Microsoft.VisualBasic.FileIO.UIOption.OnlyErrorDialogs, Microsoft.VisualBasic.FileIO.RecycleOption.SendToRecycleBin);
                    else if (File.Exists(dst)) Microsoft.VisualBasic.FileIO.FileSystem.DeleteFile(dst, Microsoft.VisualBasic.FileIO.UIOption.OnlyErrorDialogs, Microsoft.VisualBasic.FileIO.RecycleOption.SendToRecycleBin);
                    Log($"تراجع عن نسخ: مسح النسخة {dst} لسلة المحذوفات");
                }
                else if ((Directory.Exists(dst) || File.Exists(dst)) && !Directory.Exists(src) && !File.Exists(src))
                {
                    if (Directory.Exists(dst)) Directory.Move(dst, src); else File.Move(dst, src);
                    Log($"تراجع {dst} -> {src}");
                }
            }
            catch (Exception ex) { MessageBox.Show($"التراجع وقف عند {dst}: {ex.Message}"); }
        }
        _lastUndo.Clear(); RefreshFiles();
    }
    private void Organize()
    {
        if (Protected(_folder) || _folder.Length <= 3) { MessageBox.Show("المجلد ده محمي أو جذر قرص، التنظيم هنا خطر."); return; }
        var files = Directory.GetFiles(_folder).Where(f => !f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)).ToArray();
        var plan = files.Select(f => (f, cat: Kind(f).Split(' ').Last())).ToList();
        if (!Confirm($"تنظيم {plan.Count} ملف في {_folder} داخل مجلدات حسب النوع؟\n" + string.Join("\n", plan.Select(x => Path.GetFileName(x.f))))) return;
        _lastOrganize.Clear();
        foreach (var (f, cat) in plan)
        {
            var dir = Path.Combine(_folder, cat); Directory.CreateDirectory(dir);
            var dst = Path.Combine(dir, Path.GetFileName(f));
            if (!File.Exists(dst)) { File.Move(f, dst); _lastOrganize.Add((dst, f)); Log($"تنظيم {f} -> {dst}"); }
        }
        RefreshFiles(); MessageBox.Show($"خلص التنظيم: اتنقل {_lastOrganize.Count} ملف. زر التراجع يرجعهم كلهم.");
    }
    private async void Scan()
    {
        var result = new TextBlock { TextWrapping = TextWrapping.Wrap };
        Content.Children.Add(Card(result));
        result.Text = "بيفحص المجلد الحالي ومجلداته الفرعية...";
        var folder = _folder;
        string text;
        try { text = await Task.Run(() =>
        {
            var files = SafeFiles(folder).Select(f => new FileInfo(f)).Where(f => f.Exists).ToList();
            var big = files.OrderByDescending(f => f.Length).Take(10);
            var dupGroups = files.GroupBy(f => f.Length).Where(g => g.Count() > 1 && g.Key > 0)
                .SelectMany(g => g.GroupBy(f => Hash(f.FullName))).Where(g => g.Count() > 1).ToList();
            var temp = files.Where(f => new[] { ".tmp", ".temp", ".log", ".cache" }.Contains(f.Extension.ToLowerInvariant()));
            var sb = new StringBuilder();
            sb.AppendLine($"🔍 فحص {folder}: {files.Count} ملف، الحجم الكلي {Gb(files.Sum(f => f.Length))}");
            sb.AppendLine("\n📦 أكبر الملفات:");
            foreach (var f in big) sb.AppendLine($"• {f.Name} — {Gb(f.Length)}");
            sb.AppendLine($"\n♻️ مكررات مؤكدة بالهاش: {dupGroups.Count} مجموعة");
            foreach (var g in dupGroups.Take(10)) sb.AppendLine("• " + string.Join("  |  ", g.Select(f => f.FullName)));
            sb.AppendLine($"\n🧹 مؤقتات مرشحة للمسح: {temp.Count()} ملف — {Gb(temp.Sum(f => f.Length))} (المسح من مدير الملفات بموافقتك)");
            return sb.ToString();
        }); } catch (Exception ex) { text = "⚠️ " + ex.Message; }
        result.Text = text;
    }
    private static IEnumerable<string> SafeFiles(string root)
    {
        var stack = new Stack<string>(); stack.Push(root);
        while (stack.Count > 0)
        {
            var dir = stack.Pop();
            string[] files; try { files = Directory.GetFiles(dir); } catch { continue; }
            foreach (var f in files) yield return f;
            try { foreach (var d in Directory.GetDirectories(dir)) stack.Push(d); } catch { }
        }
    }
    private static string Hash(string p) { try { using var sha = SHA256.Create(); using var fs = File.OpenRead(p); return Convert.ToHexString(sha.ComputeHash(fs)); } catch { return Guid.NewGuid().ToString(); } }

    // ---------- جهازي ----------
    private void ShowDevice()
    {
        _page = "device";
        Title("🖥️ جهازي بالكامل");
        var lines = new List<string>();
        void Query(string wql, Func<ManagementObject, string> fmt) { try { using var s = new ManagementObjectSearcher(wql); foreach (ManagementObject o in s.Get()) lines.Add(fmt(o)); } catch { } }
        Query("SELECT Manufacturer,Model FROM Win32_ComputerSystem", o => $"💻 الجهاز: {o["Manufacturer"]} {o["Model"]}");
        Query("SELECT Name,LoadPercentage FROM Win32_Processor", o => $"⚙️ المعالج: {o["Name"]} — الحمل {o["LoadPercentage"]}%");
        Query("SELECT Name,AdapterRAM FROM Win32_VideoController", o => $"🎮 كارت الشاشة: {o["Name"]}");
        Query("SELECT Caption,Version FROM Win32_OperatingSystem", o => $"🪟 النظام: {o["Caption"]} {o["Version"]}");
        Query("SELECT EstimatedChargeRemaining,BatteryStatus FROM Win32_Battery", o => $"🔋 البطارية: {o["EstimatedChargeRemaining"]}%");
        var (total, free) = Ram(); lines.Add($"🧠 الرام {Gb(total)} — الفاضي {Gb(free)}");
        foreach (var d in DriveInfo.GetDrives().Where(d => d.IsReady)) lines.Add($"💾 قرص {d.Name} الفاضي {Gb(d.TotalFreeSpace)} من {Gb(d.TotalSize)}");
        var sp = new StackPanel(); foreach (var l in lines) sp.Children.Add(Txt(l, 17));
        Content.Children.Add(Card(sp));
        Content.Children.Add(Txt("🚀 برامج بدء التشغيل", 20, true));
        var startup = new ListBox { Height = 180 };
        try { using var s = new ManagementObjectSearcher("SELECT Name,Command FROM Win32_StartupCommand"); foreach (ManagementObject o in s.Get()) startup.Items.Add($"{o["Name"]} — {o["Command"]}"); } catch { }
        Content.Children.Add(startup);
    }

    // ---------- البرامج والألعاب ----------
    private void ShowApps()
    {
        _page = "apps";
        Title("📚 مكتبة البرامج والألعاب");
        var search = new TextBox { Text = "" };
        Content.Children.Add(Txt("ابحث ودوس دبل كليك لتشغيل البرنامج:"));
        Content.Children.Add(search);
        var list = new ListBox { Height = 460 };
        var apps = InstalledApps();
        void Fill(string q) { list.Items.Clear(); foreach (var a in apps.Where(a => a.name.Contains(q, StringComparison.OrdinalIgnoreCase))) list.Items.Add(new ListBoxItem { Content = $"📦 {a.name}", Tag = a.path }); }
        search.TextChanged += (_, _) => Fill(search.Text);
        list.MouseDoubleClick += (_, _) => { if (list.SelectedItem is ListBoxItem i && i.Tag is string p && !string.IsNullOrEmpty(p)) Process.Start(new ProcessStartInfo(p) { UseShellExecute = true }); };
        Fill("");
        Content.Children.Add(list);
        var games = SteamGames();
        var sp = new StackPanel(); sp.Children.Add(Txt("🎮 ألعاب Steam", 20, true));
        if (games.Count == 0) sp.Children.Add(Txt("مش لاقي مكتبة Steam على الجهاز."));
        foreach (var g in games) { var name = g; sp.Children.Add(Btn($"🎮 {name}", () => Process.Start(new ProcessStartInfo("steam://") { UseShellExecute = true }))); }
        Content.Children.Add(Card(sp));
    }
    private static List<(string name, string path)> InstalledApps()
    {
        var result = new List<(string, string)>();
        foreach (var (hive, view) in new[] { (RegistryHive.LocalMachine, RegistryView.Registry64), (RegistryHive.LocalMachine, RegistryView.Registry32), (RegistryHive.CurrentUser, RegistryView.Default) })
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                using var key = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
                if (key == null) continue;
                foreach (var sub in key.GetSubKeyNames())
                {
                    using var app = key.OpenSubKey(sub);
                    var name = app?.GetValue("DisplayName") as string;
                    var icon = app?.GetValue("DisplayIcon") as string ?? "";
                    if (!string.IsNullOrWhiteSpace(name)) result.Add((name, icon.Split(',')[0].Trim('"')));
                }
            }
            catch { }
        }
        return result.GroupBy(a => a.Item1).Select(g => g.First()).OrderBy(a => a.Item1).ToList();
    }
    private static List<string> SteamGames()
    {
        var games = new List<string>();
        foreach (var root in new[] { @"C:\Program Files (x86)\Steam\steamapps", @"D:\SteamLibrary\steamapps", @"C:\SteamLibrary\steamapps" })
        {
            try { foreach (var f in Directory.GetFiles(root, "appmanifest_*.acf")) { var m = System.Text.RegularExpressions.Regex.Match(File.ReadAllText(f), "\"name\"\\s+\"([^\"]+)\""); if (m.Success) games.Add(m.Groups[1].Value); } } catch { }
        }
        return games.Distinct().OrderBy(g => g).ToList();
    }

    // ---------- المجلس ومركز الذكاء الاصطناعي ----------
    private static string KeyFile(string provider) => Path.Combine(DataDir, $"key-{provider}.bin");
    private static void SaveKey(string provider, string key) => File.WriteAllBytes(KeyFile(provider), ProtectedData.Protect(Encoding.UTF8.GetBytes(key), null, DataProtectionScope.CurrentUser));
    private static string? LoadKey(string provider) { try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(KeyFile(provider)), null, DataProtectionScope.CurrentUser)); } catch { return null; } }
    private static string AiUsageFile => Path.Combine(DataDir, "ai-usage.json");
    private int AiUsedToday(string provider)
    {
        try
        {
            if (!File.Exists(AiUsageFile)) return 0;
            using var doc = JsonDocument.Parse(File.ReadAllText(AiUsageFile));
            if (doc.RootElement.GetProperty("date").GetString() != DateTime.Now.ToString("yyyy-MM-dd")) return 0;
            return doc.RootElement.TryGetProperty(provider, out var v) ? v.GetInt32() : 0;
        }
        catch { return 0; }
    }
    private void AiCountUse(string provider)
    {
        var counts = new Dictionary<string, int>();
        foreach (var pr in new[] { "ChatGPT", "Claude", "Gemini" }) counts[pr] = AiUsedToday(pr);
        counts[provider]++;
        try { File.WriteAllText(AiUsageFile, JsonSerializer.Serialize(new { date = DateTime.Now.ToString("yyyy-MM-dd"), ChatGPT = counts["ChatGPT"], Claude = counts["Claude"], Gemini = counts["Gemini"] })); } catch { }
    }
    private void ShowCouncil()
    {
        _page = "council";
        Title("🤖 مركز الذكاء الاصطناعي ومجلس MISO");
        Content.Children.Add(Txt("🧭 ميزو — ✍️ Claude — 🔎 Gemini — 💬 ChatGPT. 🔍 كيستو خطه خاص بره المجموعة. المفاتيح بتتحفظ مشفرة على جهازك بس (DPAPI) ومش بتظهر في الواجهة بعد حفظها."));
        var keys = new StackPanel();
        foreach (var provider in new[] { "ChatGPT", "Claude", "Gemini" })
        {
            var row = new WrapPanel();
            var box = new PasswordBox { Width = 320 };
            row.Children.Add(Txt($"{provider}: {(LoadKey(provider) != null ? "المفتاح محفوظ ✅" : "لسه ما اتحفظش")}"));
            row.Children.Add(box);
            row.Children.Add(Btn("💾 احفظ المفتاح مشفر", () => { if (box.Password.Length > 8) { SaveKey(provider, box.Password); ShowCouncil(); } }));
            keys.Children.Add(row);
        }
        Content.Children.Add(Card(keys));
        var chat = new TextBox { Height = 300, IsReadOnly = true, TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        Content.Children.Add(chat);
        var input = new TextBox { Height = 70, TextWrapping = TextWrapping.Wrap, AcceptsReturn = true };
        Content.Children.Add(input);
        var row2 = new WrapPanel();
        foreach (var provider in new[] { "ChatGPT", "Claude", "Gemini" })
        {
            var p = provider;
            row2.Children.Add(Btn($"اسأل {p}", async () =>
            {
                var q = input.Text.Trim(); if (q.Length == 0) return;
                chat.AppendText($"\n🧑 أبو أحمد: {q}\n");
                var key = LoadKey(p);
                if (key == null) { chat.AppendText($"⚠️ {p}: احفظ مفتاحه الأول من فوق عشان يرد حقيقي.\n"); return; }
                if (AiUsedToday(p) >= _aiDailyCap) { chat.AppendText($"🛑 {p}: وصلت سقف الإنفاق اليومي ({_aiDailyCap} سؤال). ارفعه من الإعدادات في الوضع المتقدم لو قررت.\n"); return; }
                AiCountUse(p);
                chat.AppendText($"⏳ {p} بيرد...\n");
                try { chat.AppendText($"{p}: {await AskAi(p, key, q)}\n"); }
                catch (Exception ex) { chat.AppendText($"⚠️ {p}: {ex.Message}\n"); }
            }));
        }
        Content.Children.Add(row2);
    }
    private static async Task<string> ReadOk(HttpResponseMessage r) { var body = await r.Content.ReadAsStringAsync(); if (!r.IsSuccessStatusCode) throw new Exception($"رد الخدمة {(int)r.StatusCode}: {body[..Math.Min(300, body.Length)]}"); return body; }
    private static async Task<string> AskAi(string provider, string key, string question)
    {
        if (provider == "ChatGPT")
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "https://api.openai.com/v1/chat/completions");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", key);
            req.Content = new StringContent(JsonSerializer.Serialize(new { model = "gpt-4o-mini", messages = new[] { new { role = "user", content = question } } }), Encoding.UTF8, "application/json");
            using var doc = JsonDocument.Parse(await ReadOk(await Http.SendAsync(req)));
            return doc.RootElement.GetProperty("choices")[0].GetProperty("message").GetProperty("content").GetString() ?? "";
        }
        if (provider == "Claude")
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "https://api.anthropic.com/v1/messages");
            req.Headers.Add("x-api-key", key); req.Headers.Add("anthropic-version", "2023-06-01");
            req.Content = new StringContent(JsonSerializer.Serialize(new { model = "claude-sonnet-4-5", max_tokens = 1024, messages = new[] { new { role = "user", content = question } } }), Encoding.UTF8, "application/json");
            using var doc = JsonDocument.Parse(await ReadOk(await Http.SendAsync(req)));
            return doc.RootElement.GetProperty("content")[0].GetProperty("text").GetString() ?? "";
        }
        using var req2 = new HttpRequestMessage(HttpMethod.Post, "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent");
        req2.Headers.Add("x-goog-api-key", key);
        req2.Content = new StringContent(JsonSerializer.Serialize(new { contents = new[] { new { parts = new[] { new { text = question } } } } }), Encoding.UTF8, "application/json");
        using var doc2 = JsonDocument.Parse(await ReadOk(await Http.SendAsync(req2)));
        return doc2.RootElement.GetProperty("candidates")[0].GetProperty("content").GetProperty("parts")[0].GetProperty("text").GetString() ?? "";
    }

    // ---------- الحماية والنسخ ----------
    private void ShowProtection()
    {
        _page = "protection";
        Title("🛡️ الحماية والنسخ الاحتياطي");
        var sp = new StackPanel();
        sp.Children.Add(Txt("نقاط الاستعادة الموجودة:", 18, true));
        try { using var s = new ManagementObjectSearcher(@"root\default", "SELECT Description,CreationTime FROM SystemRestore"); foreach (ManagementObject o in s.Get()) sp.Children.Add(Txt($"• {o["Description"]} — {o["CreationTime"]}")); } catch { sp.Children.Add(Txt("مش قادر أقرأ نقاط الاستعادة (غالباً محتاجة صلاحيات مدير).")); }
        sp.Children.Add(Btn("🛡️ افتح أمان ويندوز", () => Process.Start(new ProcessStartInfo("windowsdefender:") { UseShellExecute = true })));
        sp.Children.Add(Btn("📌 إنشاء نقطة استعادة (محتاج مدير)", () =>
        {
            if (!Confirm("إنشاء نقطة استعادة دلوقتي؟")) return;
            var psi = new ProcessStartInfo("powershell.exe", "-NoProfile -Command \"Checkpoint-Computer -Description 'HESHmatAI'\"") { UseShellExecute = true, Verb = "runas" };
            Process.Start(psi);
        }));
        Content.Children.Add(Card(sp));
        var backup = new StackPanel();
        backup.Children.Add(Txt("💾 نسخ احتياطي لمجلد", 18, true));
        backup.Children.Add(Txt("اختر مجلد المصدر ومجلد الوجهة، والنسخ بيتم بعد تأكيدك ومن غير مسح أي حاجة من المصدر."));
        string src = "", dst = "";
        var lbl = Txt("لسه ما اخترتش");
        backup.Children.Add(Btn("📂 اختر المصدر", () => { var d = new OpenFolderDialog(); if (d.ShowDialog() == true) { src = d.FolderName; lbl.Text = $"من {src} إلى {dst}"; } }));
        backup.Children.Add(Btn("📂 اختر الوجهة", () => { var d = new OpenFolderDialog(); if (d.ShowDialog() == true) { dst = d.FolderName; lbl.Text = $"من {src} إلى {dst}"; } }));
        backup.Children.Add(lbl);
        backup.Children.Add(Btn("💾 ابدأ النسخ الاحتياطي", () =>
        {
            if (src == "" || dst == "") { MessageBox.Show("اختر المصدر والوجهة الأول."); return; }
            if (string.Equals(dst, src, StringComparison.OrdinalIgnoreCase) || dst.StartsWith(src + "\\", StringComparison.OrdinalIgnoreCase) || Protected(src)) { MessageBox.Show("الوجهة هي المصدر نفسه أو جواه، أو المصدر محمي. اختر وجهة بره المصدر."); return; }
            var srcFiles = SafeFiles(src).ToList();
            if (srcFiles.Count == 0) { MessageBox.Show("المجلد المصدر فاضي، دي مش نسخة احتياطية حقيقية. اختر مجلد فيه ملفاتك."); return; }
            var target = Path.Combine(dst, $"HESHmatAI-backup-{DateTime.Now:yyyyMMdd-HHmm}");
            if (!Confirm($"نسخ {src} إلى {target}؟")) return;
            CopyDir(src, target);
            var copied = SafeFiles(target).ToList();
            if (copied.Count < srcFiles.Count) { MessageBox.Show($"النسخ ناقص: اتنسخ {copied.Count} من {srcFiles.Count} ملف. راجع الملفات المقفولة وحاول تاني."); return; }
            Log($"نسخ احتياطي {src} -> {target} ({copied.Count} ملف)");
            try { File.WriteAllText(BackupDoneFile, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")); }
            catch (Exception ex) { MessageBox.Show($"النسخ خلص بس ما قدرناش نسجل علامة النسخ الاحتياطي: {ex.Message}"); return; }
            MessageBox.Show($"خلص النسخ الاحتياطي واتحقق منه: {copied.Count} ملف.");
        }));
        Content.Children.Add(Card(backup));
    }

    // ---------- التحديثات ----------
    private void ShowUpdates()
    {
        _page = "updates";
        Title("🔄 التحديثات");
        var status = Txt("إصدار البرنامج الحالي: 1.0.1");
        Content.Children.Add(Card(status));
        // نسخة Microsoft Store: التحديث بييجي من المتجر نفسه، ممنوع التحديث الذاتي من بره
        bool isPackaged = AppContext.BaseDirectory.Contains("\\WindowsApps\\", StringComparison.OrdinalIgnoreCase);
        if (isPackaged)
        {
            Content.Children.Add(Card(Txt("دي نسخة Microsoft Store — التحديثات بتنزل تلقائياً من المتجر. افتح المتجر وادخل على المكتبة عشان تتأكد إنك على أحدث نسخة.")));
            Content.Children.Add(Btn("🛍️ افتح تحديثات Microsoft Store", () => Process.Start(new ProcessStartInfo("ms-windows-store://downloadsandupdates") { UseShellExecute = true })));
        }
        else Content.Children.Add(Btn("🔄 في تحديث؟", async () =>
        {
            status.Text = "بيفحص GitHub...";
            try
            {
                var json = await Http.GetStringAsync("https://raw.githubusercontent.com/heshmatahmedeg-stack/mizo-laptop-organizer/main/native/native-manifest.json");
                using var doc = JsonDocument.Parse(json);
                var version = doc.RootElement.GetProperty("version").GetString();
                var url = doc.RootElement.GetProperty("url").GetString();
                var sha = doc.RootElement.GetProperty("sha256").GetString();
                if (!Version.TryParse(version, out var v) || v <= new Version(1,0,1)) { status.Text = "أنت على أحدث نسخة ✅"; return; }
                if (!Confirm($"في إصدار جديد {version}. تنزيله وتثبيته؟")) return;
                var zip = Path.Combine(Path.GetTempPath(), "heshmatai-update.zip");
                File.WriteAllBytes(zip, await Http.GetByteArrayAsync(url));
                if (!string.Equals(Hash(zip), sha, StringComparison.OrdinalIgnoreCase)) { status.Text = "⚠️ بصمة التحديث مش مطابقة، وقفنا التثبيت."; return; }
                var staging = Path.Combine(Path.GetTempPath(), "heshmatai-staging");
                if (Directory.Exists(staging)) Directory.Delete(staging, true);
                System.IO.Compression.ZipFile.ExtractToDirectory(zip, staging);
                var script = Path.Combine(Path.GetTempPath(), "heshmatai-apply-update.ps1");
                File.WriteAllText(script, $"Start-Sleep 2; Copy-Item -Path '{staging}\\*' -Destination '{AppContext.BaseDirectory}' -Recurse -Force; Start-Process '{Path.Combine(AppContext.BaseDirectory, "HESHmatAI.exe")}'");
                Process.Start(new ProcessStartInfo("powershell.exe", $"-NoProfile -ExecutionPolicy Bypass -File \"{script}\"") { UseShellExecute = true });
                Log($"تحديث {version} اتنزل واتحقق وبيتثبت");
                Application.Current.Shutdown();
            }
            catch (Exception ex) { status.Text = $"⚠️ {ex.Message}"; }
        }));
        Content.Children.Add(Btn("🪟 Windows Update", () => Process.Start(new ProcessStartInfo("ms-settings:windowsupdate") { UseShellExecute = true })));
    }

    private void ShowSettings()
    {
        _page = "settings";
        Title("⚙️ الإعدادات");
        var sp = new StackPanel();
        sp.Children.Add(Txt($"📁 مجلد بيانات البرنامج: {DataDir}"));
        sp.Children.Add(Txt($"📜 سجل العمليات: {LogFile}"));
        sp.Children.Add(Btn("📂 افتح مجلد البيانات", () => Process.Start(new ProcessStartInfo(DataDir) { UseShellExecute = true })));
        var simple = new CheckBox { Content = "الوضع البسيط (5 أقسام واضحة)", IsChecked = _simpleMode };
        simple.Click += (_, _) => { _simpleMode = simple.IsChecked == true; SaveSettings(); BuildNav(); };
        sp.Children.Add(simple);
        sp.Children.Add(Txt("✅ مدير الملفات بصلاحيات كاملة فوراً بقرار أبو أحمد 2026-12-18 (إلغاء تقييد القص والمسح لحد أول نسخ احتياطي، خلافاً لاعتراض المجلس وترتيب كيستو). الضمانات باقية: موافقة صريحة بالأسماء، مسح للسلة بس، حماية نظام، تراجع وسجل."));
        var capRow = new WrapPanel();
        capRow.Children.Add(Txt("سقف أسئلة الذكاء الاصطناعي اليومي لكل نموذج:"));
        var capBox = new TextBox { Text = _aiDailyCap.ToString(), Width = 70 };
        capRow.Children.Add(capBox);
        capRow.Children.Add(Btn("💾 احفظ السقف", () => { if (int.TryParse(capBox.Text, out var v)) { _aiDailyCap = Math.Clamp(v, 1, 1000); SaveSettings(); MessageBox.Show($"السقف اليومي بقى {_aiDailyCap} سؤال لكل نموذج."); } }));
        sp.Children.Add(capRow);
        sp.Children.Add(Txt(BackupDone ? "✅ أول نسخة احتياطية اتعملت واتسجلت." : "لسه ما اتعملتش أول نسخة احتياطية — وده ما بيقيدش مدير الملفات بقرار أبو أحمد، بس النسخ الاحتياطي لسه مهم."));
        sp.Children.Add(Txt("⏸️ مؤجل حالياً بقرار المجلس: متجر الإضافات، الحساب الموحد، والمزامنة السحابية — مخاطرة وتعقيد بلا عائد لمستخدم واحد دلوقتي."));
        sp.Children.Add(Txt("HESHmat AI — لوحة التحكم الشاملة، إصدار 1.0.1 (لسه ما اتجربش على ويندوز أبو أحمد — أول تشغيل عنده هو الحكم)"));
        Content.Children.Add(Card(sp));
    }
}
