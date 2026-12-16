# My Laptop Info – مواصفات جهازي

أول Plugin رسمي على منصة الإضافات (انظر `docs/PLUGINS.md`)، وقسم مستقل
مقترح داخل البرنامج بأيقونة مستقلة. فحص تلقائي بقراءة Windows وWMI/CIM،
من غير إدخال موديل يدوياً. **تطوير مستقل:** لا مساس بالمستقرة 3.1.1 على
جهاز أبو أحمد، ولا تثبيت/دمج قبل عرض المخرجات وموافقته. الوحدة قابلة
للدمج في HESHmat AI (دوال منظمة المدخلات/المخرجات).

## الملفات

| الملف | دوره |
|---|---|
| `device-info/MizoDeviceInfo.psm1` | الوحدة: قراءة CIM، تحويل وتنقية، تحليل محلي، تقرير وPDF محلي |
| `device-info/index.html` | واجهة عربية RTL: «افحص الجهاز الآن» / «حدّث المواصفات» / «صدّر تقرير PDF» |
| `device-info/icon.svg` + `device-info/icon.png` | أيقونة مستقلة للقسم |
| `plugins/device-info/plugin.json` | تعريف الـPlugin: اسم وأيقونة ووصف وإصدار وتصنيف وصلاحيات قراءة فقط وأوامر |
| `tests/MizoDeviceInfo.Tests.ps1` | اختبارات Pester ببيانات CIM محاكاة |

الواجهة تعمل داخل البرنامج عبر جسر `window.MizoDeviceInfo`
(`scan()` / `exportPdf()`) الذي يستدعي الوحدة؛ فتحها منفردة في متصفح
لا يفحص الجهاز (تعرض تقرير JSON محفوظاً فقط، وPDF بطباعة المتصفح المحلية).

## ما يُعرض

الشركة والموديل (والرقم التعريفي عند الحاجة وبموافقة صريحة فقط)، CPU
والأنوية والتردد، GPU وذاكرته، RAM والسعة والسرعة والشرائح والفتحات،
الأقراص HDD/SSD والسعات والحالة إن دعمت القراءة، اللوحة الأم وBIOS،
الشاشة والدقة ومعدل التحديث إن أمكن، البطارية والسعة التصميمية والحالية
والصحة إن توفرت، الشبكة والواي فاي والبلوتوث، منافذ/أجهزة USB الظاهرة،
Windows وإصداره وآخر تحديثاته المقروءة، التعريفات ذات المشكلات.
ما تعذّر قراءته يظهر في `Unavailable` بسبب واضح بدل التخمين.

مصادر CIM (قراءة فقط): `Win32_ComputerSystem/Product`، `Win32_Processor`،
`Win32_VideoController`، `Win32_PhysicalMemory/Array`، `Win32_DiskDrive` +
`MSFT_PhysicalDisk` (نوع/حالة القرص)، `Win32_LogicalDisk`،
`Win32_BaseBoard`، `Win32_BIOS`، `Win32_DesktopMonitor`، `Win32_Battery` +
`BatteryStaticData/BatteryFullChargedCapacity` (root\wmi)،
`Win32_NetworkAdapter`، `Win32_PnPEntity` (بلوتوث/USB/مشكلات تعريف)،
`Win32_OperatingSystem`، `Win32_QuickFixEngineering`.

## الدوال

| الدالة | المدخلات | المخرجات | أمان |
|---|---|---|---|
| `Get-MizoDeviceInfo` | `-CimData` (محاكاة للاختبار)، `-IncludeSensitiveIdentifiers` | كائن المواصفات المنظم كاملاً | قراءة فقط، بلا شبكة، معرفات محجوبة افتراضياً |
| `ConvertTo-MizoDeviceInfo` | `-CimData`، `-IncludeSensitiveIdentifiers` | نفس الكائن من بيانات خام | دالة نقية قابلة للاختبار |
| `Protect-MizoDeviceReportData` | `-Info` | نسخة عميقة منقّاة | يحجب serial/UUID/MAC وأي نص بشكل MAC |
| `Get-MizoDeviceAnalysis` | `-Info` | نقاط قوة/ضعف، مناسب لفئات برامج وألعاب، ترقيات رام/تخزين، مشكلات تعريف، توصيات، ما تعذّر الحكم عليه | قواعد محلية، كل نتيجة بدليلها من القراءات |
| `Format-MizoDeviceReport` | `-Info`، `-Analysis`، `-IncludeSensitiveIdentifiers` | أسطر تقرير عربية | منقّى افتراضياً حتى لو الكائن حساس |
| `Export-MizoDeviceReportPdf` | `-Info`، `-Path`، `-IncludeSensitiveIdentifiers` | `{Success, Path, Pages, Error}` | PDF محلي (رسم GDI+ عربي + كاتب PDF داخلي)، بلا إنترنت |

## التحليل الذكي المحلي

قواعد واضحة على القراءات فقط: حجم الرام وفتحاتها الفاضية، وجود SSD أو
HDD فقط وحالة القرص والمساحة الفاضية، أنوية المعالج، ذاكرة كارت الشاشة،
صحة البطارية، أجهزة التعريف ذات المشكلات. «برامج وألعاب مناسبة» فئات
مشروطة بالقراءات (مكتبي/برمجة/مونتاج وألعاب متوسطة/ثقيلة) لا ادعاءات
عن عناوين بعينها. كل نتيجة تحمل `Evidence` من القراءة، وغياب قراءة يعني
«تعذر الحكم» صراحة.

## الأمان

- قراءة فقط: لا كتابة في النظام، لا تثبيت تعريفات، لا تغيير إعدادات.
- لا جمع ولا إرسال للإنترنت: الوحدة بلا أي كود شبكة.
- أرقام تسلسلية/UUID/MAC مستبعدة افتراضياً من العرض والتقارير العامة،
  ولا تظهر إلا بـ `-IncludeSensitiveIdentifiers` بعد موافقة صريحة من
  المستخدم على ذلك بعينه، والتقرير العام/PDF منقّى ما لم تُعطَ الموافقة
  نفسها للتقرير.
- صلاحيات الـPlugin: `device.read` و`storage.read` و`report.export.local`
  و`assistant.commands` — تُطلب وتُعرض وتُوافق عليها مرتبطة بالإصدار.

## الاختبارات وحدودها

`tests/MizoDeviceInfo.Tests.ps1` يغطي التحويل والتنقية والتحليل وتنسيق
التقرير وبنية PDF ببيانات CIM محاكاة. **قراءات WMI الفعلية تحتاج
Windows 11**، واختبارات Pester **لم تُشغَّل هنا لعدم توفر pwsh**؛
لا تُدّعى أي نتيجة جهاز حقيقي.
