# AI Monitor (AI İzleme)

[English](#english) | [Türkçe](#turkce) | [فارسی](#farsi) | [日本語](#japanese)

---

<a id="english"></a>
## English

A lightweight, offline floating side window for **Google Antigravity**, **OpenAI Codex**, and **Anthropic Claude Code**.

Keep your active **rules**, **skills**, **built-in & custom subagents**, and **project protocols** visible in one compact panel across **Windows, macOS, and Linux**, using only Python's standard library and zero internet requests.

### What It Does

- **Multi-Platform Tabs:** Tracks **Google Antigravity**, **OpenAI Codex**, and **Anthropic Claude Code** independently. When two or more tools are configured, a tab bar lets you switch between them while live status dots show activity across all connected tools.
- **Zero Tokens, Zero Internet, Low Memory:** Runs entirely locally on Python's standard library (`tkinter`, `json`, `sqlite3`) with no external packages, no AI API calls, and no outbound network traffic (typically under 100 MB RAM; ~35-45 MB measured on Windows 11 with Python 3.12).
- **Live Local Metrics:** Two compact bottom bars display local RAM usage (selected AI tool vs. AI Monitor) alongside local context token counts and, for Codex, rate-limit percentages recorded in local session logs.
- **At-a-Glance Colors:** **Green** = active right now (or rule file present in this project), **Blue** = used in the previous turn, **Amber** = a drawer skill was invoked and promoted to the front.
- **Hover & One-Click Copy:** Hover any item to read what it does; click to copy ready-to-use chat syntax (`/skill`, `$skill`, `@file`).
- **Four Languages & Two Themes:** Interface available in **English**, **Turkish**, **Persian (RTL)**, and **Japanese** (auto-detected on first launch) with **Dark** (default) and **Light** themes.
- **Offline Skill Integrity Check (`SHA-256`):** Records a local `SHA-256` content baseline (`~/.ai-monitor/skill_hashes.json`) for every discovered skill file and alerts you (`! changed`) if a file's content changes later, even when its modification timestamp is rolled back. Hover any skill to see its last-modified timestamp and click **Approve** when a change is expected.
- **Supported Formats:** Project and global rules (`GEMINI.md`, `AGENTS.md`, `AGENTS.override.md`, `CLAUDE.md`, `CLAUDE.local.md`, `.agents/rules/`, `.claude/rules/`), skills and Claude commands (`SKILL.md`, `.claude/commands/`), custom subagents (`.md` and Codex `.toml`), and content-detected project protocols.

### Requirements

- **Python 3.10+** with **Tkinter** (included by default on Windows and official macOS installers; on Linux install via `sudo apt install python3-tk` or your distro's Tk package).

### Installation

```bash
# Windows
python install.py

# macOS / Linux
python3 install.py
```

The installer copies the two runtime scripts into `~/.ai-monitor/`, connects hooks only for the AI tools you select (always saving a timestamped backup before editing any existing config file), and creates a native OS launcher.

**Optional flags:**
- `--dry-run` : Preview planned changes without modifying any files.
- `--yes` / `-y` : Skip interactive confirmation prompts.
- `--no-launch` : Install without opening the window right away.
- `--no-desktop` : Skip the Desktop shortcut on Windows.
- `--platforms antigravity,codex,claude` : Install for specific tool(s) only (explicitly empty values are rejected).
- `--lang en|tr|fa|ja` : Override installer and initial UI language.

> **OpenAI Codex note:** Local session logs and SQLite threads are monitored automatically without extra setup. For hook events as well, enable hooks in Codex settings (`/hooks`). Cloud ChatGPT threads do not run on local files, so local rule/skill/agent highlights activate only in local sessions.

### Uninstallation

```bash
# Windows
python uninstall.py

# macOS / Linux
python3 uninstall.py
```

The uninstaller removes only AI Monitor's own hook entries, verified shortcuts, and owned app files. Your unrelated hooks, custom-edited scripts or launchers, and personal files are preserved.

**Optional flags:** `--dry-run`, `--yes` / `-y`, `--keep-data` (keep `settings.json`, `local_descriptions.json`, and `skill_hashes.json`), `--platforms antigravity,codex,claude`, `--lang en|tr|fa|ja`.

### Privacy, Safety & Testing

- **Fully Local:** AI Monitor never sends data over the internet. Its only network socket is local loopback (`127.0.0.1` UDP) to focus an existing window or close it cleanly during updates/uninstalls.
- **Non-Destructive:** Existing hook configs are backed up before edits, symlinks/junctions are rejected when reading local data, and the hook observer always returns exit code `0` so it never blocks your AI tool.
- **Testing & Platform Note:** Offline regression tests can be run with `python -m unittest discover -s tests -v`. Developed and live-tested on **Windows** (Windows 11, Python 3.12); **macOS and Linux** code paths follow standard OS conventions and are covered by offline unit tests, but have **not yet been live-tested on physical macOS or Linux machines**.

### License & Attribution

Independent open-source project (not affiliated with Google, OpenAI, or Anthropic). Released into the public domain under [The Unlicense](LICENSE). Free to use, modify, and share. Created by **Oktay Orhun** with **Google Antigravity** and **OpenAI Codex** (`v1.0`).

---

<a id="turkce"></a>
## Türkçe

**Google Antigravity**, **OpenAI Codex** ve **Anthropic Claude Code** için hafif, tamamen çevrimdışı çalışan yüzen izleme penceresi.

Çalışırken devrede olan **kurallarınızı**, **yeteneklerinizi**, **yerleşik ve özel vekillerinizi** ve **proje protokollerinizi** **Windows, macOS ve Linux** üzerinde ek Python paketi kurmadan ve internete bağlanmadan tek bir küçük yan pencerede izlemenizi sağlar.

### Ne İşe Yarar?

- **Çoklu Platform Sekmeleri:** **Google Antigravity**, **OpenAI Codex** ve **Anthropic Claude Code** ortamlarını birbirinden bağımsız takip eder. İki veya daha fazla araç bağlıysa üstteki sekme çubuğu üzerinden geçiş yapabilir, her aracın durumunu canlı renkli noktalardan görebilirsiniz.
- **Sıfır Token, Sıfır İnternet, Düşük Bellek:** Yapay zekâ API'lerine istek göndermez, internet erişimi kullanmaz ve yalnızca Python'ın kendi standart kütüphanesiyle (`tkinter`, `json`, `sqlite3`) çalışır (100 MB'nin altında bellek kullanımı; Windows 11 ve Python 3.12'de ~35-45 MB ölçülmüştür).
- **Canlı Yerel Göstergeler:** Alt kısımdaki iki sabit şerit, seçili yapay zekâ aracının ve AI İzleme'nin anlık yerel RAM tüketimini; ayrıca yerel oturum kayıtlarındaki bağlam token kullanımını ve Codex için yerel kota yüzdelerini gösterir.
- **Tek Bakışta Renk Dili:** **Yeşil** = şu an aktif (veya kural dosyası bu projede mevcut), **Mavi** = az önceki turda kullanıldı, **Sarı** = alt çekmecedeki bir yetenek çağrıldığı için öne çıktı.
- **Üzerine Gel ve Tek Tıkla Kopyala:** Herhangi bir satırın üzerine geldiğinizde ne işe yaradığını okuyabilir, tıkladığınızda sohbete hazır çağrı biçimiyle (`/yetenek`, `$yetenek`, `@dosya`) kopyalayabilirsiniz.
- **Dört Dil ve İki Tema:** İlk açılışta sistem diline göre otomatik seçilen **Türkçe**, **İngilizce**, **Farsça (sağdan sola)** ve **Japonca** arayüz ile **Koyu** (varsayılan) ve **Açık** tema desteği sunar.
- **Çevrimdışı Yetenek Bütünlük Kontrolü (`SHA-256`):** Keşfedilen her yetenek dosyasının içerik parmak izini yerelde (`~/.ai-monitor/skill_hashes.json`) saklar; dosya içeriği sonradan değişirse (değişiklik tarihi geriye alınmış olsa bile) `! değişti` uyarısı gösterir. Üzerine gelerek son değişiklik tarihini görebilir, beklenen bir değişiklikse **Onayla** düğmesiyle yeni temeli kaydedebilirsiniz.
- **Desteklenen Dosya Yapıları:** Genel ve proje kuralları (`GEMINI.md`, `AGENTS.md`, `AGENTS.override.md`, `CLAUDE.md`, `CLAUDE.local.md`, `.agents/rules/`, `.claude/rules/`), yetenekler ve Claude komutları (`SKILL.md`, `.claude/commands/`), özel vekiller (`.md` ve Codex `.toml`) ve içerikten tanınan proje protokolleri.

### Gereksinimler

- **Python 3.10+** ve **Tkinter** (Windows ve resmî macOS kurulumlarında hazır gelir; Linux'ta `sudo apt install python3-tk` veya dağıtımınızın Tk paketiyle kurulur).

### Kurulum

```bash
# Windows
python install.py

# macOS / Linux
python3 install.py
```

Kurulum aracı iki ana betiği `~/.ai-monitor/` klasörüne kopyalar, yalnızca seçili yapay zekâ araçlarının kancalarını (mevcut ayar dosyasının tarihli yedeğini alarak) bağlar ve işletim sisteminize uygun kısayolu oluşturur.

**İsteğe bağlı seçenekler:**
- `--dry-run` : Hiçbir dosyayı değiştirmeden yapılacak işlemleri önizler.
- `--yes` / `-y` : Onay sorularını otomatik geçer.
- `--no-launch` : Kurulum sonunda pencereyi otomatik açmaz.
- `--no-desktop` : Windows'ta Masaüstü kısayolu oluşturmaz.
- `--platforms antigravity,codex,claude` : Yalnızca belirtilen araç(lar) için kurulum yapar (boş değer reddedilir).
- `--lang en|tr|fa|ja` : Kurulum ve başlangıç arayüz dilini belirler.

> **OpenAI Codex notu:** Yerel oturum günlükleri ve SQLite kayıtları ek ayar olmadan otomatik izlenir. Kanca olaylarını da kullanmak isterseniz Codex ayarlarından hooks özelliğini etkinleştirebilirsiniz (`/hooks`). Bulutta çalışan ChatGPT sohbetleri yerel dosyalar üzerinde çalışmadığından, yerel kural/yetenek/vekil vurguları yalnızca yerel oturumlarda yanar.

### Kaldırma

```bash
# Windows
python uninstall.py

# macOS / Linux
python3 uninstall.py
```

Kaldırma aracı yalnızca AI İzleme'nin kendi eklediği kanca kayıtlarını, doğrulanmış kısayollarını ve uygulama dosyalarını kaldırır. Başka araçların kancalarına, sizin değiştirdiğiniz betik veya kısayollara ve kişisel dosyalarınıza dokunmaz.

**İsteğe bağlı seçenekler:** `--dry-run`, `--yes` / `-y`, `--keep-data` (`settings.json`, `local_descriptions.json` ve `skill_hashes.json` dosyalarını korur), `--platforms antigravity,codex,claude`, `--lang en|tr|fa|ja`.

### Gizlilik, Güvenlik ve Test

- **Tamamen Yerel:** Hiçbir veriyi dışarıya göndermez. Tek ağ bağlantısı, açık pencereyi öne getirmek veya güncelleme/kaldırma sırasında kapatmak için bilgisayar içi (`127.0.0.1` UDP) iletişimidir.
- **Zararsız Çalışma:** Ayar dosyaları değiştirilmeden önce yedeklenir, güvensiz bağlantı yönlendirmeleri (`symlink`/`junction`) reddedilir ve kanca gözlemcisi yapay zekâ aracınızı kilitlememek için her durumda `0` çıkış koduyla döner.
- **Test ve Platform Notu:** Çevrimdışı testleri `python -m unittest discover -s tests -v` komutuyla çalıştırabilirsiniz. **Windows** ortamında (Windows 11, Python 3.12) geliştirilmiş ve canlı olarak test edilmiştir; **macOS ve Linux** desteği standart sistem kurallarına göre hazırlanmış ve çevrimdışı birim testlerinden geçirilmiştir, ancak **macOS ve Linux üzerinde henüz canlı masaüstü testi yapılmamıştır**.

### Lisans ve Katkı

Bağımsız bir açık kaynak projesidir (Google, OpenAI veya Anthropic ile bağlantılı değildir). [The Unlicense](LICENSE) kapsamında kamu malıdır; özgürce kullanabilir, değiştirebilir ve paylaşabilirsiniz. **Oktay Orhun** tarafından **Google Antigravity** ve **OpenAI Codex** ile hazırlanmıştır (`v1.0`).

---

<a id="farsi"></a>
## فارسی

یک پنجره شناور، سبک و کاملاً آفلاین برای پایش **Google Antigravity**، **OpenAI Codex** و **Anthropic Claude Code**.

هنگام کار با هوش مصنوعی، **قوانین**، **مهارت‌ها**، **کارگزاران داخلی و ویژه** و **پروتکل‌های پروژه** فعال خود را در یک پنجره جمع‌وجور روی **Windows، macOS و Linux** بدون نصب کتابخانه اضافی و بدون اتصال به اینترنت مشاهده کنید.

### قابلیت‌های اصلی

- **زبانه‌های چندسکویی:** محیط‌های **Google Antigravity**، **OpenAI Codex** و **Anthropic Claude Code** را به‌طور مستقل پایش می‌کند. با اتصال دو یا چند ابزار، نوار زبانه در بالا ظاهر می‌شود و نقطه رنگی هر زبانه وضعیت زنده آن را نشان می‌دهد.
- **صفر توکن، صفر اینترنت، مصرف حافظه کم:** هیچ درخواستی به API هوش مصنوعی یا اینترنت نمی‌فرستد و تنها با کتابخانه استاندارد Python (`tkinter`، `json`، `sqlite3`) اجرا می‌شود (مصرف حافظه زیر ۱۰۰ مگابایت؛ حدود ۳۵ تا ۴۵ مگابایت در Windows 11 با Python 3.12).
- **نوارهای زنده محلی:** دو نوار ثابت در پایین پنجره مصرف حافظه محلی (ابزار انتخاب‌شده و خود پایش AI)، تعداد توکن‌های زمینه نشست محلی و برای Codex درصد سقف‌های ثبت‌شده در گزارش محلی را نمایش می‌دهند.
- **معنای رنگ‌ها:** **سبز** = هم‌اکنون فعال (یا فایل قانون در این پروژه موجود است)، **آبی** = در نوبت پیشین استفاده شده، **زرد** = مهارتی از کشوی پایین فراخوانی شده و به بالا آمده است.
- **توضیح با اشاره و کپی با یک کلیک:** با نگه داشتن ماوس روی هر ردیف توضیح آن نمایش داده می‌شود و با کلیک، دستور آماده اجرا (`/skill`، `$skill`، `@file`) در کلیپ‌بورد کپی می‌شود.
- **چهار زبان و دو پوسته:** رابط کاربری به زبان‌های **انگلیسی**، **ترکی**، **فارسی (راست‌به‌چپ)** و **ژاپنی** (تشخیص خودکار در اولین اجرا) با پوسته **تیره** (پیش‌فرض) و **روشن**.
- **بررسی آفلاین اصالت مهارت‌ها (`SHA-256`):** اثرانگشت محتوای هر فایل مهارت را به‌صورت محلی (`~/.ai-monitor/skill_hashes.json`) ذخیره می‌کند و اگر محتوای فایل بعداً تغییر کند (حتی اگر تاریخ فایل به عقب برگردانده شود) هشدار `! تغییر کرد` را نمایش می‌دهد. با نگه داشتن ماوس آخرین زمان تغییر را می‌بینید و با **تأیید** مبنای تازه ثبت می‌شود.
- **قالب‌های پشتیبانی‌شده:** قوانین عمومی و پروژه (`GEMINI.md`، `AGENTS.md`، `AGENTS.override.md`، `CLAUDE.md`، `CLAUDE.local.md`، `.agents/rules/`، `.claude/rules/`)، مهارت‌ها و فرمان‌های Claude (`SKILL.md`، `.claude/commands/`)، کارگزاران ویژه (`.md` و `.toml` در Codex) و پروتکل‌های شناسایی‌شده از محتوا.

### پیش‌نیازها

- **Python 3.10+** به همراه **Tkinter** (در Windows و نصاب رسمی macOS به‌طور پیش‌فرض وجود دارد؛ در Linux با `sudo apt install python3-tk` یا بسته Tk توزیع خود نصب کنید).

### نصب

```bash
# Windows
python install.py

# macOS / Linux
python3 install.py
```

نصاب دو اسکریپت اصلی را در پوشه `~/.ai-monitor/` قرار می‌دهد، پیش از ویرایش فایل تنظیمات هر ابزار نسخه پشتیبان تاریخ‌دار می‌سازد و میانبر بومی سیستم‌عامل را ایجاد می‌کند.

**گزینه‌های اختیاری:**
- `--dry-run` : پیش‌نمایش تغییرات بدون ویرایش هیچ فایلی.
- `--yes` / `-y` : عبور از پرسش‌های تأیید.
- `--no-launch` : نصب بدون باز کردن خودکار پنجره.
- `--no-desktop` : نساختن میانبر دسکتاپ در Windows.
- `--platforms antigravity,codex,claude` : نصب فقط برای ابزارهای مشخص‌شده (مقدار خالی رد می‌شود).
- `--lang en|tr|fa|ja` : تعیین زبان نصاب و زبان اولیه رابط کاربری.

> **نکته برای OpenAI Codex:** گزارش نشست‌های محلی و SQLite بدون تنظیم اضافی پایش می‌شوند. برای دریافت رویدادهای هوک نیز می‌توانید قابلیت hooks را در تنظیمات Codex فعال کنید (`/hooks`). گفت‌وگوهای ابری ChatGPT روی پوشه‌های محلی اجرا نمی‌شوند، بنابراین نشانگرهای محلی تنها در نشست‌های محلی فعال می‌گردند.

### حذف

```bash
# Windows
python uninstall.py

# macOS / Linux
python3 uninstall.py
```

حذف‌کننده تنها هوک‌ها، میانبرهای تأییدشده و فایل‌های متعلق به پایش AI را پاک می‌کند و به سایر هوک‌ها، میانبرها یا اسکریپت‌های ویرایش‌شده و فایل‌های شخصی شما دست نمی‌زند.

**گزینه‌های اختیاری:** `--dry-run`، `--yes` / `-y`، `--keep-data` (حفظ `settings.json`، `local_descriptions.json` و `skill_hashes.json`)، `--platforms antigravity,codex,claude`، `--lang en|tr|fa|ja`.

### حریم خصوصی، ایمنی و آزمون

- **کاملاً محلی:** هیچ داده‌ای به بیرون ارسال نمی‌شود. تنها ارتباط شبکه‌ای، ارتباط داخلی `127.0.0.1` UDP برای آوردن پنجره باز به جلو یا بستن امن آن هنگام به‌روزرسانی/حذف است.
- **عملکرد ایمن:** پیش از تغییر هر فایل تنظیمات نسخه پشتیبان گرفته می‌شود، مسیرهای پیوندی ناامن (`symlink`/`junction`) رد می‌شوند و ناظر هوک همواره با کد خروج `0` برمی‌گردد تا ابزار هوش مصنوعی شما متوقف نشود.
- **آزمون و سازگاری:** آزمون‌های آفلاین با دستور `python -m unittest discover -s tests -v` اجرا می‌شوند. در محیط **Windows** (ویندوز ۱۱، Python 3.12) توسعه داده شده و به‌صورت زنده آزمایش شده است؛ پشتیبانی **macOS و Linux** بر اساس استانداردهای سیستم‌عامل پیاده‌سازی و با آزمون‌های واحدی آفلاین بررسی شده، اما **هنوز روی سیستم‌های واقعی macOS و Linux آزمایش زنده نشده است**.

### مجوز و اعتبار

پروژه‌ای مستقل و متن‌باز است (وابسته به Google، OpenAI یا Anthropic نیست). تحت [The Unlicense](LICENSE) در مالکیت عمومی قرار دارد؛ استفاده، ویرایش و بازنشر آن آزاد است. تهیه شده توسط **Oktay Orhun** با استفاده از **Google Antigravity** و **OpenAI Codex** (`v1.0`).

---

<a id="japanese"></a>
## 日本語

**Google Antigravity**、**OpenAI Codex**、**Anthropic Claude Code** 向けの軽量・完全オフライン常駐モニターです。

作業中に有効な **ルール**、**スキル**、**標準／カスタムエージェント**、**プロジェクト規約** を、追加の Python パッケージやインターネット通信なしで **Windows・macOS・Linux** 上のコンパクトなサイドウィンドウに一覧表示します。

### 主な機能

- **マルチプラットフォーム切替:** **Google Antigravity**、**OpenAI Codex**、**Anthropic Claude Code** を独立して監視します。2つ以上のツールが連携されると上部にタブが表示され、状態ドットで稼働状況をひと目で確認できます。
- **トークン消費ゼロ・通信なし・低メモリ:** AI API 呼び出しや外部通信は一切行わず、Python 標準ライブラリ（`tkinter`・`json`・`sqlite3`）のみで動作します（メモリ使用量 100 MB 未満、Windows 11 / Python 3.12 で約 35-45 MB を実測）。
- **ローカル計測バー:** ウィンドウ下部の固定バーに、選択中ツールと AI モニター自身のローカル RAM 使用量、ローカル履歴のコンテキストトークン数、Codex のローカル上限使用率を表示します。
- **直感的な色分け:** **緑** = 現在稼働中（またはプロジェクト内にルールファイルあり）、**青** = 直前ターンで使用、**黄** = 折りたたみ内のスキルが呼び出され前面表示中。
- **ホバー説明＆ワンクリックコピー:** 各項目にカーソルを合わせると説明を表示し、クリックするとチャット入力形式（`/skill`、`$skill`、`@file`）でコピーします。
- **4言語・2テーマ対応:** 初回起動時に OS 言語から自動選択される **英語**・**トルコ語**・**ペルシア語（RTL）**・**日本語** 表示と、**ダーク**（初期値）／**ライト** テーマに対応しています。
- **オフラインのスキル整合性チェック（`SHA-256`）:** 検出された各スキルファイルの `SHA-256` 基準ハッシュをローカル（`~/.ai-monitor/skill_hashes.json`）に保存し、更新日時が戻されていても内容が書き換わっていれば `! 変更あり` で知らせます。ホバーで最終更新日時を確認でき、意図した変更であれば **承認** で基準を更新できます。
- **対応フォーマット:** 共通／プロジェクトルール（`GEMINI.md`、`AGENTS.md`、`AGENTS.override.md`、`CLAUDE.md`、`CLAUDE.local.md`、`.agents/rules/`、`.claude/rules/`）、スキルおよび Claude コマンド（`SKILL.md`、`.claude/commands/`）、カスタムエージェント（`.md` および Codex `.toml`）、内容から検出されるプロジェクト規約。

### 動作要件

- **Python 3.10 以上** と **Tkinter**（Windows および macOS 公式インストーラーには標準同梱。Linux では `sudo apt install python3-tk` などディストリビューションの Tk パッケージを導入してください）。

### インストール

```bash
# Windows
python install.py

# macOS / Linux
python3 install.py
```

インストーラーは本体スクリプト 2 本を `~/.ai-monitor/` に配置し、選択した AI ツールのフック設定のみを（既存ファイルのタイムスタンプ付きバックアップを作成したうえで）更新し、OS 標準のランチャーを作成します。

**主なオプション:**
- `--dry-run` : ファイルを変更せずに実行予定のみを表示します。
- `--yes` / `-y` : 確認プロンプトを省略します。
- `--no-launch` : インストール後に自動起動しません。
- `--no-desktop` : Windows のデスクトップショートカット作成を省略します。
- `--platforms antigravity,codex,claude` : 指定したツールのみセットアップします（空指定は拒否されます）。
- `--lang en|tr|fa|ja` : インストーラーおよび初期 UI 言語を指定します。

> **OpenAI Codex についての補足:** ローカルのセッションログと SQLite 履歴は追加設定なしで自動監視されます。フックイベントも併用する場合は Codex 設定から hooks を有効にしてください（`/hooks`）。クラウド上の ChatGPT 会話はローカルファイルを使用しないため、ローカルのルール・スキル・エージェント強調はローカルセッション時のみ点灯します。

### アンインストール

```bash
# Windows
python uninstall.py

# macOS / Linux
python3 uninstall.py
```

AI モニターが追加したフック項目、確認済みランチャー、本体ファイルのみを削除します。他ツールのフック、ユーザーが変更したスクリプトやショートカット、個人ファイルには触れません。

**主なオプション:** `--dry-run`、`--yes` / `-y`、`--keep-data`（`settings.json`・`local_descriptions.json`・`skill_hashes.json` を保持）、`--platforms antigravity,codex,claude`、`--lang en|tr|fa|ja`。

### プライバシー・安全性・テスト

- **完全ローカル動作:** 外部へのデータ送信は一切ありません。唯一の通信は、既存ウィンドウの前面表示や更新／削除時の終了に使うローカルループバック（`127.0.0.1` UDP）のみです。
- **非破壊設計:** 設定変更前の自動バックアップ、危険なリンク（`symlink`/`junction`）の拒否を行い、フック監視スクリプトは常に終了コード `0` で返るため AI ツールの動作を妨げません。
- **テストと環境補足:** オフライン回帰テストは `python -m unittest discover -s tests -v` で実行できます。**Windows** 環境（Windows 11・Python 3.12）で開発し、実機で動作確認を行っています。**macOS および Linux** 対応は各 OS の標準仕様に沿って実装しオフライン単体テストで検証していますが、**macOS・Linux の実機でのライブテストはまだ行っていません**。

### ライセンス・クレジット

独立したオープンソースプロジェクトです（Google、OpenAI、Anthropic とは提携していません）。[The Unlicense](LICENSE) のもとパブリックドメインとして公開しており、自由に利用・改変・共有できます。**Oktay Orhun** が **Google Antigravity** と **OpenAI Codex** を用いて制作しました（`v1.0`）。
