# MizoOrganizer.Core — واجهة Windows Agent

وحدة PowerShell مستقلة (`core/MizoOrganizer.Core.psm1`) فيها منطق «منظم اللاب»
مستخرج من إصدار 3.1.2، من غير أي WinForms أو MessageBox أو اعتماد على عناصر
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
$actions = @($chosen | ForEach-Object {
    New-MizoAction -Type $_.Action -Source $_.Path -Destination $_.Destination -Size $_.Size })
# اعرض $actions على المستخدم، وبعد موافقته على القائمة دي بالذات:
$approval = New-MizoApproval -Actions $actions -Purpose 'execute'
$result   = Invoke-MizoExecute -Actions $actions -Approval $approval
```

تفريغ سلة المحذوفات (الحذف النهائي الوحيد) محتاج موافقة **منفصلة** إضافية
مرتبطة بإجراء `recycle` لوحده (`-RecycleBinApproval`)، ولازم تكون كائن موافقة
مختلف عن موافقة التنفيذ.

## الدوال

### مسارات وإعدادات وسجل

| الدالة | المدخلات | المخرجات | أمان |
|---|---|---|---|
| `Get-MizoPaths` | `-InstallRoot` (اختياري، الافتراضي `%LOCALAPPDATA%\MizoOrganizer`) | `InstallRoot, AppDir, DataDir, AppBackupDir, UpdatesDir, LogFile, SettingsFile, LastMoveFile, BackupRoot` | حساب مسارات فقط، لا ينشئ شيئاً. فصل `app/data/backup` كما في 3.1.2 |
| `Get-MizoSettings` | `-SettingsFile` اختياري | كائن الإعدادات بنفس حقول 3.1.2 (`updateManifestUrl, checkOnStartup, declinedVersion, lastUpdateCheck`) | قراءة فقط؛ ملف تالف/مفقود = قيم افتراضية |
| `Save-MizoSettings` | `-Settings`, `-SettingsFile` اختياري | لا شيء | يكتب `data\settings.json` فقط، بنفس صيغة JSON |
| `Get-MizoManifestUrl` | `-Settings`, `-AppDir` اختياريان | رابط manifest أو `''` | إعداد المستخدم أولاً ثم `app\config.json`، كما في 3.1.2 |
| `Write-MizoLog` | `-Text`, `-LogFile` اختياري | لا شيء | إلحاق فقط بنفس صيغة سطر السجل وبادئاته (`SCAN/MOVE/EXECUTE/UNDO/UPDATE...`) |

### قياس وحماية

| الدالة | المدخلات | المخرجات | أمان |
|---|---|---|---|
| `Format-MizoSize` | `-Bytes` | نص عربي (`1.50 جيجا`...) | نفس عتبات ودقة 3.1.2 بالضبط |
| `Get-MizoFolderSize` | `-Path` | `[long]` بايت | قراءة فقط؛ مجلد مفقود = 0 |
| `Test-MizoProtectedPath` | `-Path` | `[bool]` | حارس Windows/Program Files/ProgramData/System Volume Information/$Recycle.Bin وجذور الأقراص، بما فيها المسار نفسه في آخر السلسلة |
| `Get-MizoDriveInfo` | `-Letters` (الافتراضي `C,D`) | قائمة `{Letter, Exists, Free, Used, Total, PercentFree, FreeFormatted, TotalFormatted}` | قراءة فقط |

### موافقة مرتبطة

| الدالة | المدخلات | المخرجات | أمان |
|---|---|---|---|
| `New-MizoAction` | `-Type` (`temp/cache/recycle/backup/moveD/move/undo/update`)، `-Source`، `-Destination` (مجلد الوجهة)، `-Size` | `{Type, Source, Destination, Size}` | الوجهة لازم تتثبت قبل الموافقة لأنها جزء من البصمة |
| `New-MizoApproval` | `-Actions`، `-Purpose`، `-ExpiresInMinutes` اختياري (0 = بلا انتهاء) | `{Id, Purpose, Fingerprint, ActionCount, Actions, IssuedAt, ExpiresAt}` | بصمة SHA256 للقائمة المرتبة؛ تُنشأ فقط بعد عرض القائمة نفسها على المستخدم |
| `Test-MizoApproval` | `-Approval`, `-Actions` | `{Valid, Reason, ApprovalId, ExpectedFingerprint, ActualFingerprint}` | يتحقق أيضاً من عدم تعديل الموافقة نفسها ومن انتهائها |

### فحص ومكررات وألعاب (قراءة فقط)

| الدالة | المدخلات | المخرجات | أمان |
|---|---|---|---|
| `Invoke-MizoScan` | `-UserProfile/-LocalAppData/-AppData/-TempPath/-BackupRoot/-BackupStamp/-MoveTargetRoot` اختياريات، `-IncludeDeepScan`، `-SkipGames` | `{Drives, UserFolders, LargestFiles, Proposals, Totals{Safe,Review,Move}, ReportLines, SteamGamesOnC, PlayGames, IsAdmin, DeepAreas, SystemFiles, Programs, BiggestFiles, BackupDir}` | قراءة فقط، لا مسح ولا نقل ولا رفع صلاحيات. الاقتراح `{Category, CategoryKey(Safe/Review/Move), Title, Size, Action, Path, Extra, Destination}` بنفس تصنيفات وعتبات 3.1.2 |
| `Get-MizoDuplicates` | `-Paths` أو `-Files`، `-MinSizeBytes` (الافتراضي 1MB) | مجموعات `{Name, Size, Hash, Keep, Duplicates, WastedBytes}` | تجميع بالاسم والحجم أولاً ثم SHA256 للمرشحين فقط؛ `Keep` أول نسخة (مرتبة) مقترح إبقاؤها |
| `Get-MizoSteamGames` | `-SteamPath` اختياري | قائمة `{Name, AppId, Size, Library, GamePath, Drive}` | قراءة فقط؛ لا يكتب `libraryfolders.vdf` ولا يعدل appmanifest؛ نقل اللعبة بيد Steam نفسه |
| `Get-MizoPlayGamesInfo` | `-LocalAppData/-UserProfile` اختياريان | `{Size, Paths}` أو `$null` | قراءة فقط بالحجم الفعلي؛ البيانات دي لا تُنقل يدوياً أبداً |

### تنفيذ ونقل وتراجع

| الدالة | المدخلات | المخرجات | أمان |
|---|---|---|---|
| `Invoke-MizoMoveVerified` | `-Source`, `-DestinationDir`، `-ForceCrossDrive`، `-HashProvider` (للاختبار) | `{Success, Method(SameDrive/CrossDriveVerified/Refused/Failed), Source, Destination, Hash, SourceRecycled, Error}` | داخل نفس القرص إعادة تسمية مباشرة. بين الأقراص: نسخ ثم SHA256 للمصدر والنسخة لكل ملف، ولا يُرسل الأصل لسلة المحذوفات إلا بعد المطابقة الكاملة؛ عند الاختلاف يبقى الأصل ويُبلّغ. لا حذف نهائي أبداً، ولا كتابة فوق ملف موجود (`name (1).ext`) |
| `Invoke-MizoExecute` | `-Actions`, `-Approval`، `-RecycleBinApproval` (لازم لو فيه `recycle`)، `-Paths` اختياري | `{Success, Error, Done, Failed, Results[], MovePairs[], LastMoveFile}` | تحقق البصمة قبل أي تنفيذ؛ `temp/cache` لسلة المحذوفات فقط؛ مسارات محمية مرفوضة؛ النقل الناجح يُحفظ في `data\last-move.json` بنفس صيغة `{From,To}`؛ كل خطوة في السجل |
| `Get-MizoUndoPlan` | `-Paths` اختياري | `{HasPlan, Pairs, Actions}` | قراءة فقط؛ اعرض `Actions` وخد موافقة عليها |
| `Invoke-MizoUndo` | `-Approval` (على خطة التراجع)، `-Paths` اختياري | `{Success, Error, Done, Failed, Results[]}` | يعيد قراءة `last-move.json` ويتحقق من البصمة؛ نقل متحقق بنفس القواعد |

### تحديث (لا تحديث صامت أبداً)

| الدالة | المدخلات | المخرجات | أمان |
|---|---|---|---|
| `Test-MizoUpdate` | `-ManifestUrl` أو `-ManifestPath` أو `-Manifest`، `-CurrentVersion`، `-Settings/-Paths`، `-RecordCheck` | `{UpdateAvailable, CurrentVersion, RemoteVersion, Notes, Manifest, Declined, Reason}` | فحص فقط، لا تثبيت؛ https فقط للروابط؛ بلا كتابة إعدادات إلا بـ `-RecordCheck` |
| `Invoke-MizoUpdateInstall` | `-Manifest`, `-Approval` (إجراء `update` واحد: المصدر رابط/مسار الحزمة، الوجهة `AppDir`، الحجم 0)، `-Paths`، `-LocalZipPath` (اختبار)، `-PrepareOnly` | `{Success, Stage, Error, NewVersion, ZipPath, StagingDir, BackupDir, UpdaterPath}` | موافقة مرتبطة أولاً، تنزيل https فقط، بصمة SHA256 للحزمة **قبل** الفك (عدم المطابقة = رفض وإرسال الحزمة للسلة)، تحقق من ملفات الحزمة وإصدارها، نسخة احتياطية من `app\` قبل أي تبديل، `data\` لا يُلمس، مثبّت منفصل يبدّل `app\` فقط ويتحقق ويتراجع عند الفشل ثم يعيد الفتح |

مثال تحديث:

```powershell
$check = Test-MizoUpdate
if ($check.UpdateAvailable) {
    # اعرض $check.Notes على المستخدم، وبعد موافقته:
    $paths  = Get-MizoPaths
    $action = New-MizoAction -Type update -Source $check.Manifest.zipUrl `
                             -Destination $paths.AppDir -Size 0
    $approval = New-MizoApproval -Actions @($action) -Purpose 'update'
    Invoke-MizoUpdateInstall -Manifest $check.Manifest -Approval $approval -Paths $paths
}
```

## ملاحظات للـ Agent

- لا تستدعِ دوال التنفيذ بموافقة أُنشئت من قائمة مختلفة عن المعروضة، ولا
  تعدّل القائمة بين العرض والتنفيذ — البصمة هترفض، وده مقصود.
- `Error`/`Reason` نصوص عربية جاهزة للعرض على المستخدم كما هي.
- على غير ويندوز: سلة المحذوفات والريجستري وCOM غير متاحة، والدوال تبلّغ
  بالفشل بدل أي حذف بديل. مفيش مسار حذف نهائي احتياطي في الوحدة.
- كل دالة موثقة بتعليق مساعدة PowerShell كامل: `Get-Help Invoke-MizoScan -Full`.
