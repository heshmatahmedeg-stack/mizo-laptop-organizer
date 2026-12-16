# MizoOrganizer.Core — واجهة Windows Agent

> **تحديث الدمج (3.2.0):** دُمجت هذه المرحلة في البرنامج بموافقة أبو أحمد الصريحة، وتُسلَّم كتحديث من داخل البرنامج. الإشارات أدناه لمرحلة التطوير المستقلة تاريخية.


وحدة PowerShell مستقلة (`core/MizoOrganizer.Core.psm1`) فيها منطق «منظم اللاب»
مستخرج من مصدر 3.1.2 غير المنشور على جهاز أبو أحمد بعد (جهازه على المستقرة 3.1.1)، من غير أي WinForms أو MessageBox أو اعتماد على عناصر
واجهة. كل دالة ترجع بيانات منظمة (`PSCustomObject`/قوائم)، والواجهة (الحالية
أو Windows Agent مستقبلاً) هي اللي تعرض وتاخد قرار المستخدم.

متوافقة مع Windows PowerShell 5.1 وPowerShell 7. الاستيراد:

```powershell
Import-Module .\core\MizoOrganizer.Core.psm1 -Force
```

## قاعدة الموافقة (الأهم)

مفيش قيمة تأكيد عامة (`$true`/`confirmed`) في الواجهة دي. أي تنفيذ محتاج
**موافقة مرتبطة بالعملية**: قائمة إجراءات محددة اتعرضت على المستخدم،
و`New-MizoApproval` بيحسب بصمة SHA256 للقائمة مرتبة (نوع + مصدر + وجهة + حجم
لكل إجراء). دوال التنفيذ بتتحقق إن القائمة اللي هتتنفذ فعلاً بصمتها مطابقة
تماماً؛ أي إضافة/حذف/تعديل مسار أو حجم يبطل التنفيذ ويرجع خطأ واضحاً،
ومفيش أي إجراء بيتنفذ جزئياً قبل التحقق.

```powershell
$scan    = Invoke-MizoScan
$chosen  = $scan.Proposals | Where-Object CategoryKey -eq 'Safe'
$actions = @($chosen | ForEach-Object { ConvertTo-MizoAction -InputObject $_ })
# اعرض $actions على المستخدم، وبعد موافقته على القائمة دي بالذات:
$approval = New-MizoApproval -Actions $actions -Purpose 'execute'
$result   = Invoke-MizoExecute -Actions $actions -Approval $approval
```

تفريغ سلة المحذوفات (الحذف النهائي الوحيد) محتاج موافقة **منفصلة** إضافية
مرتبطة بإجراء `recycle` لوحده (`-RecycleBinApproval` بغرض `recycle-bin`)
وببصمة محتوى السلة وقت الفحص، ولازم تكون كائن موافقة مختلف عن موافقة
التنفيذ. الموافقة لمرة واحدة وبانتهاء افتراضي 15 دقيقة، واستهلاكها
يُحفظ على القرص قبل التنفيذ في `data/consumed-approvals.log` (إلحاقي،
بصمة SHA256 لكل موافقة، ضمن `-Paths` المستخدم) فيبقى «لمرة واحدة» بعد
إعادة التشغيل لا في ذاكرة الجلسة فقط؛ سجل تالف أو غير قابل للكتابة =
رفض قبل أي تنفيذ. وقبل أي تنفيذ
تُعاد قياس الحالة الفعلية (وجود/حجم/توقيت كل ملف، ومحتوى السلة) وأي
اختلاف عن المعروض يرفض الخطة كلها. مؤقت/كاش قائمة ملفات صريحة من وقت
الفحص، لا إعادة تعداد عند التنفيذ.

## الدوال

### مسارات وإعدادات وسجل

| الدالة | المدخلات | المخرجات | أمان |
|---|---|---|---|
| `Get-MizoPaths` | `-InstallRoot` أو `-AppDir` (الاشتقاق كالقديم: أب مجلد `app`؛ الافتراضي `%LOCALAPPDATA%\MizoOrganizer`) | `InstallRoot, AppDir, DataDir, AppBackupDir, UpdatesDir, LogFile, SettingsFile, LastMoveFile, ConsumedApprovalsFile, BackupRoot` | حساب مسارات فقط، لا ينشئ شيئاً. فصل `app/data/backup` كما في مصدر 3.1.2، ولا ينشئ مجلدات |
| `Get-MizoSettings` | `-SettingsFile` اختياري | كائن الإعدادات بنفس حقول 3.1.2 (`updateManifestUrl, checkOnStartup, declinedVersion, lastUpdateCheck`) | قراءة فقط؛ ملف تالف/مفقود = قيم افتراضية |
| `Save-MizoSettings` | `-Settings`, `-SettingsFile` اختياري | لا شيء | يكتب `data\settings.json` فقط، بنفس صيغة JSON |
| `Get-MizoManifestUrl` | `-Settings`, `-AppDir` اختياريان | رابط manifest أو `''` | إعداد المستخدم أولاً ثم `app\config.json`، كما في 3.1.2 |
| `Write-MizoLog` | `-Text`, `-LogFile` اختياري | لا شيء | إلحاق فقط بنفس صيغة سطر السجل وبادئاته (`SCAN/MOVE/EXECUTE/UNDO/UPDATE...`) |

### قياس وحماية

| الدالة | المدخلات | المخرجات | أمان |
|---|---|---|---|
| `Format-MizoSize` | `-Bytes` | نص عربي (`1.50 جيجا`...) | نفس عتبات ودقة 3.1.2 بالضبط |
| `Get-MizoFolderSize` | `-Path` | `[long]` بايت | قراءة فقط؛ مجلد مفقود = 0 |
| `Test-MizoProtectedPath` | `-Path` | `[bool]` | تطبيع كامل أولاً (نسبي، `C:Windows`، `%SystemRoot%`، 8.3، نقاط أخيرة، **حرف SUBST يُحل لهدفه الحقيقي** عبر QueryDosDevice وسلاسل SUBST، junction/symlink) ثم حارس Windows/Program Files/ProgramData/System Volume Information/$Recycle.Bin والجذور؛ الغامض محمي |
| `Get-MizoDriveInfo` | `-Letters` (الافتراضي `C,D`) | قائمة `{Letter, Exists, Free, Used, Total, PercentFree, FreeFormatted, TotalFormatted}` | قراءة فقط |

### موافقة مرتبطة

| الدالة | المدخلات | المخرجات | أمان |
|---|---|---|---|
| `New-MizoAction` / `ConvertTo-MizoAction` | `-Type`، `-Source`، `-Destination`، `-Size`، `-Files` (قائمة صريحة لمؤقت/كاش)، `-Snapshot` (بصمة سلة/تحديث) | `{Type, Source, Destination, Size, Files, Snapshot}` | حوّل الاقتراحات بـ `ConvertTo-MizoAction` حتى لا تضيع القوائم/البصمة |
| `New-MizoApproval` | `-Actions`، `-Purpose` (`execute/recycle-bin/undo/update`)، `-ExpiresInMinutes` (افتراضي 15، حد أقصى 60) | `{Id, Purpose, Fingerprint, ActionCount, Actions, IssuedAt, ExpiresAt}` | البصمة تشمل كل الحقول؛ لمرة واحدة؛ تُنشأ فقط بعد عرض القائمة نفسها |
| `Test-MizoApproval` | `-Approval`, `-Actions`, `-ExpectedPurpose`/`-Paths` اختياريان | `{Valid, Reason, ApprovalId, ExpectedFingerprint, ActualFingerprint}` | يتحقق أيضاً من عدم تعديل الموافقة نفسها ومن انتهائها ومن عدم استهلاكها في سجل القرص (`-Paths` نفسها المستخدمة في التنفيذ) |

### فحص ومكررات وألعاب (قراءة فقط)

| الدالة | المدخلات | المخرجات | أمان |
|---|---|---|---|
| `Invoke-MizoScan` | `-UserProfile/-LocalAppData/-AppData/-TempPath/-BackupRoot/-BackupStamp/-MoveTargetRoot` اختياريات، `-IncludeDeepScan`، `-SkipGames` | `{Drives, UserFolders, LargestFiles, Proposals, Totals{Safe,Review,Move}, ReportLines, SteamGamesOnC, PlayGames, IsAdmin, DeepAreas, SystemFiles, Programs, BiggestFiles, BackupDir}` | قراءة فقط، لا مسح ولا نقل ولا رفع صلاحيات. الاقتراح `{Category, CategoryKey(Safe/Review/Move), Title, Size, Action, Path, Extra, Destination}` بنفس تصنيفات وعتبات 3.1.2 |
| `Get-MizoDuplicates` | `-Paths` أو `-Files`، `-MinSizeBytes` (الافتراضي 1MB) | مجموعات `{Name, Size, Hash, Keep, Duplicates, WastedBytes}` | تجميع بالاسم والحجم أولاً ثم SHA256 للمرشحين فقط؛ `Keep` بأولوية `-KeepPriorityPaths` (مجلدات المستخدم بترتيب القديم)؛ نفس الملف الفيزيائي (تداخل/hardlink) نسخة واحدة |
| `Get-MizoSteamGames` | `-SteamPath` اختياري | قائمة `{Name, AppId, Size, Library, GamePath, Drive}` | قراءة فقط؛ لا يكتب `libraryfolders.vdf` ولا يعدل appmanifest؛ نقل اللعبة بيد Steam نفسه |
| `Get-MizoPlayGamesInfo` | `-LocalAppData/-UserProfile/-ProgramFiles` اختياريات (تمريرها يمنع قراءة بيئة الجهاز) | `{Size, Paths}` أو `$null` | قراءة فقط بالحجم الفعلي؛ البيانات دي لا تُنقل يدوياً أبداً |

### تنفيذ ونقل وتراجع

| الدالة | المدخلات | المخرجات | أمان |
|---|---|---|---|
| `Invoke-MizoMoveVerified` | `-Source`, `-DestinationDir`، `-ForceCrossDrive`، `-HashProvider` (للاختبار) | `{Success, Method(SameDrive/CrossDriveVerified/Refused/Failed), Source, Destination, Hash, SourceRecycled, Error}` | حرس وجهة (لا محمي/داخل المصدر/داخل مجلد البرنامج). داخل نفس وحدة التخزين الفعلية إعادة تسمية؛ العبور (GUID مختلف/mount/junction/SUBST/UNC): نسخ ثم SHA256 للمصدر والنسخة لكل ملف، ولا يُرسل الأصل لسلة المحذوفات إلا بعد المطابقة الكاملة؛ عند الاختلاف يبقى الأصل ويُبلّغ. لا حذف نهائي أبداً، ولا كتابة فوق ملف موجود (`name (1).ext`) |
| `Invoke-MizoExecute` | `-Actions`, `-Approval` (غرض `execute`)، `-RecycleBinApproval` (غرض `recycle-bin`، لازم لو فيه `recycle`)، `-Paths` | `{Success, Error, Done, Failed, Results[], MovePairs[], LastMoveFile, RescanRecommended}` | إعادة قياس الحالة الفعلية قبل أي تنفيذ ورفض الكل عند الاختلاف؛ استهلاك الموافقة؛ `temp/cache` القائمة المعتمدة فقط للسلة؛ `last-move` للناجح كلياً فقط |
| `Get-MizoUndoPlan` | `-Paths` اختياري | `{HasPlan, Pairs, Actions}` | قراءة فقط؛ اعرض `Actions` وخد موافقة عليها |
| `Invoke-MizoUndo` | `-Approval` (غرض `undo`، على خطة التراجع)، `-Paths` اختياري | `{Success, Error, Done, Failed, Results[]}` | يعيد قراءة `last-move.json` ويتحقق من البصمة؛ نقل متحقق بنفس القواعد |

### تحديث (لا تحديث صامت أبداً)

| الدالة | المدخلات | المخرجات | أمان |
|---|---|---|---|
| `Test-MizoUpdate` | `-ManifestUrl` أو `-ManifestPath` أو `-Manifest`، `-CurrentVersion`، `-Settings/-Paths`، `-RecordCheck` | `{UpdateAvailable, CurrentVersion, RemoteVersion, Notes, Manifest, Declined, Reason}` | فحص فقط، لا تثبيت؛ https فقط للروابط؛ بلا كتابة إعدادات إلا بـ `-RecordCheck` |
| `New-MizoUpdateAction` | `-Manifest`, `-Destination`, `-LocalZipPath` اختياري | إجراء تحديث واحد يربط الإصدار وبصمة الحزمة وبصمة الملاحظات | ابنِ موافقة التحديث منه دائماً |
| `Invoke-MizoUpdateInstall` | `-Manifest`, `-Approval` (غرض `update` على إجراء `New-MizoUpdateAction`)، `-Paths`، `-LocalZipPath` (اختبار)، `-PrepareOnly` | `{Success, Stage, Error, NewVersion, ZipPath, StagingDir, BackupDir, UpdaterPath}` | تحقق مبكر من نمط إصدار التحديث والحالي (أرقام ونقط، رفض `../`) قبل بناء أي مسار staging/zip أو تنزيل، موافقة مرتبطة، تنزيل https فقط، بصمة SHA256 للحزمة **قبل** الفك (عدم المطابقة = رفض وإرسال الحزمة للسلة)، تحقق من ملفات الحزمة وإصدارها، نسخة احتياطية من `app\` قبل أي تبديل، `data\` لا يُلمس، مثبّت منفصل يبدّل `app\` فقط ويتحقق ويتراجع عند الفشل ثم يعيد الفتح |

مثال تحديث:

```powershell
$check = Test-MizoUpdate
if ($check.UpdateAvailable) {
    # اعرض $check.Notes على المستخدم، وبعد موافقته:
    $paths  = Get-MizoPaths
    $action = New-MizoUpdateAction -Manifest $check.Manifest -Destination $paths.AppDir
    $approval = New-MizoApproval -Actions @($action) -Purpose 'update'
    Invoke-MizoUpdateInstall -Manifest $check.Manifest -Approval $approval -Paths $paths
}
```

## ملاحظات للـ Agent

- لا تستدعِ دوال التنفيذ بموافقة أُنشئت من قائمة مختلفة عن المعروضة، ولا
  تعدّل القائمة بين العرض والتنفيذ — البصمة هترفض، وده مقصود.
- `Error`/`Reason` نصوص عربية جاهزة للعرض على المستخدم كما هي.
- الهدف ويندوز 11 (PowerShell 5.1 و7 على ويندوز)؛ لا ادعاء عمل على
  لينكس/ماك، واختبارات Pester لم تُشغَّل في بيئة التطوير لعدم توفر pwsh.
  سلة المحذوفات والريجستري وCOM مرافقة بفحص ويندوز وتبلّغ بالفشل بدل
  أي حذف بديل.
- كل دالة موثقة بتعليق مساعدة PowerShell كامل: `Get-Help Invoke-MizoScan -Full`.
