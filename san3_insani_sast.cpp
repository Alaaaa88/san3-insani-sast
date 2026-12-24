// San3 Insani (صنع إنساني) — native C++ SAST engine with Arabic-first
// executive reporting, built for Saudi engineering teams.
//
// Pattern-based static analysis for dangerous C/C++ call sites. It is a
// fast first pass, not a dataflow analyzer: see README "Limitations".
//
// Author: Alaa Aljohani. License: MIT.

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr const char* kVersion = "1.2.0";
constexpr std::uintmax_t kMaxFileBytes = 2 * 1024 * 1024;

enum class Severity { kLow = 0, kMedium = 1, kHigh = 2, kCritical = 3 };

std::string SeverityName(Severity s) {
    switch (s) {
        case Severity::kLow: return "low";
        case Severity::kMedium: return "medium";
        case Severity::kHigh: return "high";
        case Severity::kCritical: return "critical";
    }
    return "low";
}

std::string SeverityArabic(Severity s) {
    switch (s) {
        case Severity::kLow: return "منخفضة";
        case Severity::kMedium: return "متوسطة";
        case Severity::kHigh: return "عالية";
        case Severity::kCritical: return "حرجة";
    }
    return "منخفضة";
}

bool ParseSeverity(const std::string& text, Severity* out) {
    if (text == "low") { *out = Severity::kLow; return true; }
    if (text == "medium") { *out = Severity::kMedium; return true; }
    if (text == "high") { *out = Severity::kHigh; return true; }
    if (text == "critical") { *out = Severity::kCritical; return true; }
    return false;
}

struct Rule {
    std::string id;           // e.g. "strcpy"
    Severity severity;
    std::string cwe;          // e.g. "CWE-120"
    std::string message_en;
    std::string message_ar;
    std::string remediation_en;
    std::string remediation_ar;
    // Optional custom regex; empty means the default call-site pattern
    // "\b<id>\s*\(". Used by printf-format, which must only fire when the
    // format argument is not a string literal.
    std::string pattern{};
};

const std::vector<Rule>& Rules() {
    static const std::vector<Rule> rules = {
        {"strcpy", Severity::kHigh, "CWE-120",
         "strcpy copies without checking the destination size.",
         "الدالة strcpy تنسخ دون التحقق من حجم الوجهة.",
         "Use std::string, or strncpy/snprintf with an explicit bound and guaranteed NUL termination.",
         "استخدم std::string أو strncpy/snprintf بحد صريح مع ضمان إنهاء السلسلة."},
        {"strcat", Severity::kHigh, "CWE-120",
         "strcat appends without checking the remaining destination size.",
         "الدالة strcat تضيف دون التحقق من المساحة المتبقية في الوجهة.",
         "Use std::string, or strncat with the remaining capacity.",
         "استخدم std::string أو strncat بالسعة المتبقية."},
        {"sprintf", Severity::kHigh, "CWE-120",
         "sprintf writes formatted output without a size limit.",
         "الدالة sprintf تكتب دون حد لحجم المخرجات.",
         "Use snprintf with sizeof(destination).",
         "استخدم snprintf مع sizeof للوجهة."},
        {"gets", Severity::kCritical, "CWE-242",
         "gets reads a line with no length limit at all; it cannot be used safely.",
         "الدالة gets تقرأ دون أي حد للطول ولا يمكن استخدامها بأمان.",
         "Use fgets(buffer, sizeof(buffer), stdin) or std::getline.",
         "استخدم fgets بحجم المخزن أو std::getline."},
        {"memcpy", Severity::kMedium, "CWE-120",
         "memcpy with a length that is not visibly bounded can overrun the destination.",
         "الدالة memcpy بطول غير مقيد بوضوح قد تتجاوز حدود الوجهة.",
         "Verify the length against the destination capacity, or use std::copy/std::span.",
         "تحقق من الطول مقابل سعة الوجهة أو استخدم std::copy/std::span."},
        {"system", Severity::kHigh, "CWE-78",
         "system runs a shell command; unsanitized input becomes command injection.",
         "الدالة system تنفذ أمر صدفة، والمدخلات غير المنقاة تتحول إلى حقن أوامر.",
         "Avoid the shell: exec the program directly with an argument array, and validate input.",
         "تجنب الصدفة: نفذ البرنامج مباشرة بمصفوفة وسائط وتحقق من المدخلات."},
        {"popen", Severity::kHigh, "CWE-78",
         "popen runs a shell command; unsanitized input becomes command injection.",
         "الدالة popen تنفذ أمر صدفة، والمدخلات غير المنقاة تتحول إلى حقن أوامر.",
         "Avoid the shell: use fork/exec or a library API with an argument array.",
         "تجنب الصدفة: استخدم fork/exec أو واجهة مكتبة بمصفوفة وسائط."},
        {"scanf", Severity::kMedium, "CWE-120",
         "scanf with %s and no field width can overflow the destination buffer.",
         "الدالة scanf مع %s دون عرض حقل قد تتجاوز المخزن.",
         "Add a field width (e.g. %63s for char[64]) or read with std::getline and parse.",
         "أضف عرض حقل مثل %63s أو اقرأ بـ std::getline ثم حلل."},
        {"alloca", Severity::kMedium, "CWE-770",
         "alloca allocates on the stack with no size limit; a large or attacker-controlled size can overflow the stack.",
         "الدالة alloca تخصص على المكدس دون حد للحجم، وحجم كبير أو يتحكم به المهاجم قد يتجاوز المكدس.",
         "Use std::vector or std::unique_ptr for runtime-sized buffers, with a checked maximum size.",
         "استخدم std::vector أو std::unique_ptr للمخازن ذات الحجم المتغير مع حد أقصى متحقق منه."},
        {"rand", Severity::kLow, "CWE-338",
         "rand is a weak, predictable PRNG; it must never generate tokens, session IDs, or other security values. Review whether this use is security-sensitive.",
         "الدالة rand مولد عشوائي ضعيف وقابل للتنبؤ، ولا يجب أن تولد رموزًا أو معرفات جلسات أو أي قيم أمنية. راجع ما إذا كان هذا الاستخدام حساسًا أمنيًا.",
         "For security values use std::random_device or the OS CSPRNG (e.g. getrandom/BCryptGenRandom); std::mt19937 is only for non-security simulation.",
         "للقيم الأمنية استخدم std::random_device أو مولد نظام التشغيل الآمن، أما std::mt19937 فهو للمحاكاة غير الأمنية فقط."},
        {"srand", Severity::kLow, "CWE-338",
         "srand seeds the weak rand PRNG, often with a guessable value such as the current time. Review whether anything security-sensitive depends on it.",
         "الدالة srand تزرع مولد rand الضعيف غالبًا بقيمة قابلة للتخمين مثل الوقت الحالي. راجع ما إذا كان شيء حساس أمنيًا يعتمد عليها.",
         "Remove srand/rand from security paths; use std::random_device or the OS CSPRNG for security values.",
         "أزل srand/rand من المسارات الأمنية واستخدم std::random_device أو مولد نظام التشغيل الآمن للقيم الأمنية."},
        {"mktemp", Severity::kHigh, "CWE-377",
         "mktemp only invents a temporary filename; an attacker can pre-create or symlink that path before the file is opened (race condition).",
         "الدالة mktemp تخترع اسم ملف مؤقت فقط، ويمكن للمهاجم إنشاء المسار أو ربطه رمزيًا قبل فتح الملف (حالة سباق).",
         "Use mkstemp (POSIX) which creates and opens the file atomically, or std::filesystem with exclusive creation.",
         "استخدم mkstemp التي تنشئ الملف وتفتحه ذريًا، أو std::filesystem بإنشاء حصري."},
        {"tmpnam", Severity::kHigh, "CWE-377",
         "tmpnam only invents a temporary filename; an attacker can pre-create or symlink that path before the file is opened (race condition).",
         "الدالة tmpnam تخترع اسم ملف مؤقت فقط، ويمكن للمهاجم إنشاء المسار أو ربطه رمزيًا قبل فتح الملف (حالة سباق).",
         "Use mkstemp (POSIX) which creates and opens the file atomically, or std::filesystem with exclusive creation.",
         "استخدم mkstemp التي تنشئ الملف وتفتحه ذريًا، أو std::filesystem بإنشاء حصري."},
        {"printf-format", Severity::kHigh, "CWE-134",
         "printf is called with a non-literal format argument; if input controls that string, format specifiers can read or write memory. Review where the format comes from.",
         "تُستدعى printf بوسيط تنسيق غير حرفي، وإذا تحكمت المدخلات في تلك السلسلة فقد تقرأ محددات التنسيق الذاكرة أو تكتب فيها. راجع مصدر سلسلة التنسيق.",
         "Use a literal format: printf(\"%s\", value) instead of printf(value).",
         "استخدم تنسيقًا حرفيًا مثل printf(\"%s\", value) بدلًا من تمرير القيمة نفسها كتنسيق.",
         "\\bprintf\\s*\\(\\s*[A-Za-z_]"},
    };
    return rules;
}

bool IsKnownRule(const std::string& id) {
    for (const Rule& rule : Rules()) {
        if (rule.id == id) return true;
    }
    return false;
}

// User configuration from --config and CLI flags. Empty enabled_only means
// "all rules"; when non-empty it is a whitelist. disabled always wins.
struct Config {
    std::set<std::string> disabled;
    std::set<std::string> enabled_only;
    std::map<std::string, Severity> severity_overrides;
    std::vector<std::string> excludes;
    bool has_fail_on = false;
    Severity fail_on = Severity::kLow;

    bool RuleEnabled(const std::string& id) const {
        if (disabled.count(id)) return false;
        return enabled_only.empty() || enabled_only.count(id) > 0;
    }
    Severity EffectiveSeverity(const Rule& rule) const {
        auto it = severity_overrides.find(rule.id);
        return it == severity_overrides.end() ? rule.severity : it->second;
    }
};

struct Finding {
    std::string file;
    int line = 0;
    int column = 0;
    const Rule* rule = nullptr;
    Severity severity = Severity::kLow;  // effective severity (config-aware)
    std::string snippet;
};

struct ScanStats {
    std::size_t files_scanned = 0;
    std::size_t files_skipped = 0;
    double duration_ms = 0.0;
};

// ---------- escaping ----------

std::string JsonEscape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            default:
                if (c < 0x20) {
                    const char* hex = "0123456789abcdef";
                    out += "\\u00";
                    out += hex[(c >> 4) & 0xF];
                    out += hex[c & 0xF];
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

std::string HtmlEscape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (char c : in) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out += c;
        }
    }
    return out;
}

std::string TrimWhitespace(const std::string& s) {
    std::size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    std::size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

std::string Trim(const std::string& s) {
    std::string out = TrimWhitespace(s);
    if (out.size() > 160) out = out.substr(0, 157) + "...";
    return out;
}

// Config file: one key = value per line, '#' comments, blank lines ignored.
//   disable = rand, srand          (repeatable, comma-separated)
//   enable  = strcpy, gets         (whitelist; repeatable)
//   severity.memcpy = high
//   fail_on = high
//   exclude = third_party          (repeatable)
// Unknown keys, rules, or severities are errors, never silently ignored.
bool LoadConfig(const std::string& path, Config* config, std::string* error) {
    std::ifstream in(path);
    if (!in) {
        *error = "cannot open config file: " + path;
        return false;
    }
    auto split_rules = [&](const std::string& value, std::set<std::string>* out,
                           const std::string& where) -> bool {
        std::stringstream ss(value);
        std::string item;
        while (std::getline(ss, item, ',')) {
            item = TrimWhitespace(item);
            if (item.empty()) continue;
            if (!IsKnownRule(item)) {
                *error = where + ": unknown rule '" + item + "' (see --list-rules)";
                return false;
            }
            out->insert(item);
        }
        return true;
    };

    std::string line;
    int lineno = 0;
    while (std::getline(in, line)) {
        ++lineno;
        std::string where = path + ":" + std::to_string(lineno);
        std::string text = TrimWhitespace(line.substr(0, line.find('#')));
        if (text.empty()) continue;
        std::size_t eq = text.find('=');
        if (eq == std::string::npos) {
            *error = where + ": expected key = value";
            return false;
        }
        std::string key = TrimWhitespace(text.substr(0, eq));
        std::string value = TrimWhitespace(text.substr(eq + 1));
        if (key == "disable") {
            if (!split_rules(value, &config->disabled, where)) return false;
        } else if (key == "enable") {
            if (!split_rules(value, &config->enabled_only, where)) return false;
        } else if (key == "fail_on" || key == "fail-on") {
            if (!ParseSeverity(value, &config->fail_on)) {
                *error = where + ": unknown severity '" + value + "'";
                return false;
            }
            config->has_fail_on = true;
        } else if (key == "exclude") {
            if (value.empty()) {
                *error = where + ": exclude needs a substring";
                return false;
            }
            config->excludes.push_back(value);
        } else if (key.rfind("severity.", 0) == 0) {
            std::string id = key.substr(9);
            Severity sev;
            if (!IsKnownRule(id)) {
                *error = where + ": unknown rule '" + id + "' (see --list-rules)";
                return false;
            }
            if (!ParseSeverity(value, &sev)) {
                *error = where + ": unknown severity '" + value + "'";
                return false;
            }
            config->severity_overrides[id] = sev;
        } else {
            *error = where + ": unknown key '" + key + "'";
            return false;
        }
    }
    return true;
}

// Blank out comments, string literals and char literals while preserving
// byte positions and newlines, so matches inside them are never reported
// and line/column numbers stay exact. Handles //, /* */, "...", '...',
// and simple raw strings R"delim(...)delim".
std::string StripCommentsAndStrings(const std::string& src) {
    std::string out = src;
    const std::size_t n = src.size();
    auto blank = [&](std::size_t i) {
        if (out[i] != '\n') out[i] = ' ';
    };
    std::size_t i = 0;
    while (i < n) {
        if (src[i] == '/' && i + 1 < n && src[i + 1] == '/') {
            while (i < n && src[i] != '\n') blank(i++);
        } else if (src[i] == '/' && i + 1 < n && src[i + 1] == '*') {
            blank(i++); blank(i++);
            while (i < n && !(src[i] == '*' && i + 1 < n && src[i + 1] == '/')) blank(i++);
            if (i < n) { blank(i++); if (i < n) blank(i++); }
        } else if (src[i] == 'R' && i + 1 < n && src[i + 1] == '"') {
            // Raw string: R"delim( ... )delim"
            std::size_t open = src.find('(', i + 2);
            if (open != std::string::npos && open - (i + 2) <= 16) {
                std::string delim = src.substr(i + 2, open - (i + 2));
                std::string closer = ")" + delim + "\"";
                std::size_t close = src.find(closer, open + 1);
                std::size_t end = (close == std::string::npos) ? n : close + closer.size();
                while (i < end) blank(i++);
            } else {
                ++i;
            }
        } else if (src[i] == '"' || src[i] == '\'') {
            char quote = src[i];
            blank(i++);
            while (i < n && src[i] != quote && src[i] != '\n') {
                if (src[i] == '\\' && i + 1 < n) { blank(i++); blank(i++); }
                else blank(i++);
            }
            if (i < n && src[i] == quote) blank(i++);
        } else {
            ++i;
        }
    }
    return out;
}

bool IsSuppressed(const std::string& original_line, const std::string& rule_id) {
    std::size_t pos = original_line.find("san3: ignore");
    if (pos == std::string::npos) return false;
    std::string rest = original_line.substr(pos + 12);
    // "san3: ignore" alone suppresses all rules on the line;
    // "san3: ignore strcpy" suppresses only that rule.
    return rest.find(rule_id) != std::string::npos ||
           Trim(rest).empty() ||
           Trim(rest).find_first_of("abcdefghijklmnopqrstuvwxyz") == std::string::npos;
}

bool HasSourceExtension(const fs::path& p) {
    static const std::array<const char*, 9> exts = {
        ".c", ".h", ".cpp", ".hpp", ".cc", ".cxx", ".hh", ".hxx", ".inl"};
    std::string ext = p.extension().string();
    std::transform(ext.begin(), ext.end(), ext.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return std::find(exts.begin(), exts.end(), ext) != exts.end();
}

bool IsExcludedDir(const std::string& name) {
    static const std::array<const char*, 8> dirs = {
        ".git", "build", "node_modules", ".idea", ".vscode",
        "cmake-build-debug", "cmake-build-release", "__pycache__"};
    return std::find(dirs.begin(), dirs.end(), name) != dirs.end();
}

// For printf-format: the identifier starting the first argument, read from
// the stripped line (string literals are blank, so printf("...") yields "").
std::string FirstArgIdentifier(const std::string& line, std::size_t col) {
    std::size_t open = line.find('(', col);
    if (open == std::string::npos) return "";
    std::size_t i = open + 1;
    while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i]))) ++i;
    std::size_t start = i;
    while (i < line.size() &&
           (std::isalnum(static_cast<unsigned char>(line[i])) || line[i] == '_')) ++i;
    return line.substr(start, i - start);
}

bool IsTypeKeyword(const std::string& word) {
    static const std::array<const char*, 12> words = {
        "const", "char", "void", "unsigned", "signed", "struct",
        "enum", "long", "short", "int", "float", "double"};
    return std::find(words.begin(), words.end(), word) != words.end();
}

void ScanFile(const fs::path& path, std::vector<Finding>* findings, ScanStats* stats,
              const Config& config) {
    std::error_code ec;
    std::uintmax_t size = fs::file_size(path, ec);
    if (ec || size > kMaxFileBytes) { ++stats->files_skipped; return; }

    std::ifstream in(path, std::ios::binary);
    if (!in) { ++stats->files_skipped; return; }
    std::ostringstream buffer;
    buffer << in.rdbuf();
    std::string content = buffer.str();

    // Binary guard: a NUL byte in the first block means not source text.
    std::size_t probe = std::min<std::size_t>(content.size(), 8192);
    if (content.substr(0, probe).find('\0') != std::string::npos) {
        ++stats->files_skipped;
        return;
    }
    ++stats->files_scanned;

    std::string stripped = StripCommentsAndStrings(content);

    // Split original and stripped into lines (same line count).
    std::vector<std::string> orig_lines, strip_lines;
    {
        std::istringstream a(content), b(stripped);
        std::string la, lb;
        while (std::getline(a, la)) {
            std::getline(b, lb);
            if (!la.empty() && la.back() == '\r') la.pop_back();
            if (!lb.empty() && lb.back() == '\r') lb.pop_back();
            orig_lines.push_back(la);
            strip_lines.push_back(lb);
        }
    }

    for (const Rule& rule : Rules()) {
        if (!config.RuleEnabled(rule.id)) continue;
        // Word-boundary call site: strcpy( — never matches inside
        // <filesystem>, strcpy_s, my_strcpy, or a pattern table string
        // (strings are already blanked).
        std::regex re(rule.pattern.empty() ? "\\b" + rule.id + "\\s*\\(" : rule.pattern);
        for (std::size_t ln = 0; ln < strip_lines.size(); ++ln) {
            const std::string& line = strip_lines[ln];
            auto begin = std::sregex_iterator(line.begin(), line.end(), re);
            for (auto it = begin; it != std::sregex_iterator(); ++it) {
                std::size_t col = static_cast<std::size_t>(it->position());
                // Member call (obj.system() is not the C library function.
                if (col > 0 && line[col - 1] == '.') continue;
                if (col > 1 && line[col - 2] == '-' && line[col - 1] == '>') continue;
                // A declaration such as int printf(const char*, ...);
                // is not a call with a variable format.
                if (rule.id == "printf-format" &&
                    IsTypeKeyword(FirstArgIdentifier(line, col))) continue;
                if (IsSuppressed(orig_lines[ln], rule.id)) continue;
                Finding f;
                f.file = path.string();
                f.line = static_cast<int>(ln) + 1;
                f.column = static_cast<int>(col) + 1;
                f.rule = &rule;
                f.severity = config.EffectiveSeverity(rule);
                f.snippet = Trim(orig_lines[ln]);
                findings->push_back(f);
            }
        }
    }
}

bool PathMatchesExclude(const fs::path& p, const std::vector<std::string>& excludes) {
    std::string s = p.string();
    for (const std::string& e : excludes) {
        if (!e.empty() && s.find(e) != std::string::npos) return true;
    }
    return false;
}

std::array<std::size_t, 4> CountBySeverity(const std::vector<Finding>& findings) {
    std::array<std::size_t, 4> counts = {0, 0, 0, 0};
    for (const Finding& f : findings) counts[static_cast<int>(f.severity)]++;
    return counts;
}

std::map<std::string, std::size_t> CountByRule(const std::vector<Finding>& findings) {
    std::map<std::string, std::size_t> counts;
    for (const Finding& f : findings) counts[f.rule->id]++;
    return counts;
}

// Suggested remediation order for management, highest severity first.
// This is guidance for triage, not a promised SLA.
struct PriorityStep {
    Severity severity;
    const char* action_ar;
    const char* action_en;
};

const std::array<PriorityStep, 4>& PrioritySteps() {
    static const std::array<PriorityStep, 4> steps = {{
        {Severity::kCritical, "أصلح قبل أي إطلاق، وراجع ما إذا كان الكود يعمل في الإنتاج الآن",
         "Fix before any release; check whether this code is already in production"},
        {Severity::kHigh, "أصلح قبل الإطلاق، أو وثّق قبول المخاطرة بموافقة الإدارة",
         "Fix before release, or document management-approved risk acceptance"},
        {Severity::kMedium, "جدول الإصلاح في أقرب دورة تطوير قادمة",
         "Schedule the fix in the next development cycle"},
        {Severity::kLow, "راجع ضمن التحسين المستمر، وارفع الأولوية فورًا إذا كان الاستخدام أمنيًا (مثل توليد الرموز)",
         "Review as continuous improvement; escalate at once if the use is security-sensitive (e.g. token generation)"},
    }};
    return steps;
}

// ---------- reports ----------

std::string TextReport(const std::vector<Finding>& findings, const ScanStats& stats,
                       const std::string& target) {
    auto counts = CountBySeverity(findings);
    std::ostringstream out;
    out << "===================================================\n";
    out << "  SAN3 INSANI (صنع إنساني) — تقرير التدقيق الأمني\n";
    out << "===================================================\n";
    out << "Target / الهدف: " << target << "\n";
    out << "Files scanned / ملفات مفحوصة: " << stats.files_scanned
        << "  Skipped / متخطاة: " << stats.files_skipped << "\n\n";
    for (const Finding& f : findings) {
        out << "[" << SeverityName(f.severity) << "] " << f.rule->id
            << " (" << f.rule->cwe << ") " << f.file << ":" << f.line << ":" << f.column << "\n";
        out << "    " << f.snippet << "\n";
        out << "    " << f.rule->message_en << "\n";
        out << "    Fix / الإصلاح: " << f.rule->remediation_en << "\n";
    }
    out << "\n---------------------------------------------------\n";
    out << "Findings / النتائج: " << findings.size()
        << " (critical/حرجة " << counts[3] << ", high/عالية " << counts[2]
        << ", medium/متوسطة " << counts[1] << ", low/منخفضة " << counts[0] << ")\n";
    if (!findings.empty()) {
        out << "Remediation priority / أولوية المعالجة:";
        bool first = true;
        for (const PriorityStep& step : PrioritySteps()) {
            std::size_t n = counts[static_cast<int>(step.severity)];
            if (n == 0) continue;
            out << (first ? " " : " -> ") << SeverityName(step.severity) << "/"
                << SeverityArabic(step.severity) << " (" << n << ")";
            first = false;
        }
        out << "\n";
        out << "By rule / حسب القاعدة:";
        bool first_rule = true;
        for (const auto& [id, n] : CountByRule(findings)) {
            out << (first_rule ? " " : ", ") << id << " x" << n;
            first_rule = false;
        }
        out << "\n";
    }
    out << "Scan time / زمن الفحص: " << stats.duration_ms << " ms\n";
    return out.str();
}

std::string JsonReport(const std::vector<Finding>& findings, const ScanStats& stats,
                       const std::string& target) {
    auto counts = CountBySeverity(findings);
    std::ostringstream out;
    out << "{\n";
    out << "  \"tool\": \"san3-insani-sast\",\n";
    out << "  \"version\": \"" << kVersion << "\",\n";
    out << "  \"target\": \"" << JsonEscape(target) << "\",\n";
    out << "  \"files_scanned\": " << stats.files_scanned << ",\n";
    out << "  \"files_skipped\": " << stats.files_skipped << ",\n";
    out << "  \"summary\": {\"total\": " << findings.size()
        << ", \"critical\": " << counts[3] << ", \"high\": " << counts[2]
        << ", \"medium\": " << counts[1] << ", \"low\": " << counts[0] << "},\n";
    out << "  \"by_rule\": {";
    bool first_rule = true;
    for (const auto& [id, n] : CountByRule(findings)) {
        out << (first_rule ? "" : ", ") << "\"" << JsonEscape(id) << "\": " << n;
        first_rule = false;
    }
    out << "},\n";
    out << "  \"findings\": [";
    for (std::size_t i = 0; i < findings.size(); ++i) {
        const Finding& f = findings[i];
        out << (i ? "," : "") << "\n    {\n";
        out << "      \"rule\": \"" << JsonEscape(f.rule->id) << "\",\n";
        out << "      \"severity\": \"" << SeverityName(f.severity) << "\",\n";
        out << "      \"cwe\": \"" << JsonEscape(f.rule->cwe) << "\",\n";
        out << "      \"file\": \"" << JsonEscape(f.file) << "\",\n";
        out << "      \"line\": " << f.line << ",\n";
        out << "      \"column\": " << f.column << ",\n";
        out << "      \"snippet\": \"" << JsonEscape(f.snippet) << "\",\n";
        out << "      \"message\": \"" << JsonEscape(f.rule->message_en) << "\",\n";
        out << "      \"remediation\": \"" << JsonEscape(f.rule->remediation_en) << "\"\n";
        out << "    }";
    }
    out << (findings.empty() ? "]\n" : "\n  ]\n");
    out << "}\n";
    return out.str();
}

std::string HtmlReport(const std::vector<Finding>& findings, const ScanStats& stats,
                       const std::string& target) {
    auto counts = CountBySeverity(findings);
    std::ostringstream out;
    out << "<!DOCTYPE html>\n<html lang=\"ar\" dir=\"rtl\">\n<head>\n";
    out << "<meta charset=\"UTF-8\">\n";
    out << "<title>تقرير التدقيق الأمني — صنع إنساني | San3 Insani Security Report</title>\n";
    out << "<style>\n"
           "body{font-family:'Segoe UI',Tahoma,Arial,sans-serif;background:#0f172a;color:#f8fafc;margin:0;padding:20px}"
           ".container{max-width:960px;margin:auto;background:#1e293b;padding:30px;border-radius:12px}"
           "h1{color:#38bdf8;text-align:center;border-bottom:2px solid #334155;padding-bottom:15px}"
           "h2{color:#7dd3fc}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}"
           ".card{flex:1;min-width:140px;background:#334155;border-radius:8px;padding:14px;text-align:center}"
           ".card b{font-size:28px;display:block}.critical{color:#f87171}.high{color:#fb923c}"
           ".medium{color:#facc15}.low{color:#4ade80}"
           "table{width:100%;border-collapse:collapse;margin-top:15px}"
           "th,td{padding:10px;text-align:right;border-bottom:1px solid #475569;vertical-align:top}"
           "th{background:#0284c7;color:#fff}code{direction:ltr;unicode-bidi:embed;background:#0f172a;"
           "padding:2px 6px;border-radius:4px;font-size:13px}.note{background:#334155;border-radius:8px;"
           "padding:14px;margin-top:18px;line-height:1.8}.en{direction:ltr;text-align:left;color:#cbd5e1}\n"
           "</style>\n</head>\n<body>\n<div class=\"container\">\n";
    out << "<h1>🛡️ تقرير التدقيق الأمني — صنع إنساني</h1>\n";
    out << "<p class=\"en\">San3 Insani SAST — executive security report. Target: "
        << HtmlEscape(target) << " · Files scanned: " << stats.files_scanned
        << " · Skipped: " << stats.files_skipped << "</p>\n";

    out << "<h2>الملخص التنفيذي | Executive summary</h2>\n";
    if (findings.empty()) {
        out << "<p>لم يتم العثور على أنماط خطيرة في النطاق المفحوص. هذا لا يعني أن الكود آمن تمامًا، "
               "بل يعني أن الفحص النمطي لم يرصد الدوال الخطيرة المعروفة.</p>\n";
        out << "<p class=\"en\">No dangerous patterns were found in the scanned scope. "
               "That is not a guarantee of safety; it means this pattern pass found none of the known risky call sites.</p>\n";
    } else {
        out << "<p>تم رصد <b>" << findings.size() << "</b> نتيجة تستحق المراجعة. "
               "النتائج الحرجة والعالية تعني مواضع قد تؤدي إلى تجاوز ذاكرة أو تنفيذ أوامر، "
               "وهي مخاطر قد تنعكس على توفر الخدمة وسلامة البيانات وثقة العملاء إذا وصلت إلى الإنتاج. "
               "يُنصح بإصلاح الحرجة والعالية قبل الإطلاق، وجدولة المتوسطة ضمن خطة تحسين قريبة.</p>\n";
        out << "<p class=\"en\">" << findings.size() << " finding(s) need review. Critical and high "
               "findings mark places that can lead to memory corruption or command execution — business "
               "risks to availability, data integrity, and customer trust if they reach production. "
               "Fix critical/high before release; schedule medium findings soon after.</p>\n";
    }

    out << "<div class=\"cards\">";
    out << "<div class=\"card\"><b class=\"critical\">" << counts[3] << "</b>حرجة<br>Critical</div>";
    out << "<div class=\"card\"><b class=\"high\">" << counts[2] << "</b>عالية<br>High</div>";
    out << "<div class=\"card\"><b class=\"medium\">" << counts[1] << "</b>متوسطة<br>Medium</div>";
    out << "<div class=\"card\"><b class=\"low\">" << counts[0] << "</b>منخفضة<br>Low</div>";
    out << "</div>\n";

    if (!findings.empty()) {
        out << "<h2>أولوية المعالجة | Remediation priority</h2>\n";
        out << "<p>ترتيب مقترح للفرز واتخاذ القرار، وليس التزامًا بمهلة زمنية. "
               "ابدأ من الأعلى، ولا تؤجل الحرجة والعالية إلى ما بعد الإطلاق.</p>\n";
        out << "<table>\n<tr><th>الأولوية<br>Priority</th><th>الخطورة<br>Severity</th>"
               "<th>العدد<br>Count</th><th>الإجراء المقترح<br>Suggested action</th></tr>\n";
        int priority = 0;
        for (const PriorityStep& step : PrioritySteps()) {
            std::size_t n = counts[static_cast<int>(step.severity)];
            if (n == 0) continue;
            ++priority;
            out << "<tr><td>" << priority << "</td><td class=\""
                << SeverityName(step.severity) << "\">" << SeverityArabic(step.severity)
                << "<br>" << SeverityName(step.severity) << "</td><td>" << n
                << "</td><td>" << step.action_ar << "<br><span class=\"en\">"
                << step.action_en << "</span></td></tr>\n";
        }
        out << "</table>\n";

        // Most frequent rules first, so repeated patterns are visible as
        // one engineering habit to fix, not scattered line items.
        std::map<std::string, std::size_t> rule_counts = CountByRule(findings);
        std::vector<std::pair<std::string, std::size_t>> by_rule(
            rule_counts.begin(), rule_counts.end());
        std::sort(by_rule.begin(), by_rule.end(),
                  [](const auto& a, const auto& b) {
                      if (a.second != b.second) return a.second > b.second;
                      return a.first < b.first;
                  });
        out << "<h2>أكثر القواعد تكرارًا | Most frequent rules</h2>\n<p>";
        bool first_rule = true;
        for (const auto& [id, n] : by_rule) {
            out << (first_rule ? "" : " · ") << "<code>" << HtmlEscape(id)
                << "</code> ×" << n;
            first_rule = false;
        }
        out << "</p>\n";
    }

    // Executives read top-down: worst findings first in the HTML table.
    std::vector<Finding> sorted = findings;
    std::sort(sorted.begin(), sorted.end(), [](const Finding& a, const Finding& b) {
        if (a.severity != b.severity) return a.severity > b.severity;
        if (a.file != b.file) return a.file < b.file;
        if (a.line != b.line) return a.line < b.line;
        return a.column < b.column;
    });

    out << "<h2>التفاصيل (مرتبة حسب الخطورة) | Findings (by severity)</h2>\n<table>\n<tr><th>الخطورة<br>Severity</th>"
           "<th>القاعدة<br>Rule</th><th>الموضع<br>Location</th><th>الكود<br>Snippet</th>"
           "<th>التفسير والإصلاح<br>Why &amp; fix</th></tr>\n";
    for (const Finding& f : sorted) {
        out << "<tr><td class=\"" << SeverityName(f.severity) << "\">"
            << SeverityArabic(f.severity) << "<br>" << SeverityName(f.severity) << "</td>";
        out << "<td><code>" << HtmlEscape(f.rule->id) << "</code><br>" << HtmlEscape(f.rule->cwe) << "</td>";
        out << "<td><code>" << HtmlEscape(f.file) << ":" << f.line << ":" << f.column << "</code></td>";
        out << "<td><code>" << HtmlEscape(f.snippet) << "</code></td>";
        out << "<td>" << HtmlEscape(f.rule->message_ar) << "<br><b>الإصلاح:</b> "
            << HtmlEscape(f.rule->remediation_ar) << "</td></tr>\n";
    }
    out << "</table>\n";

    out << "<div class=\"note\"><b>ملاحظة خصوصية (PDPL):</b> هذا الفحص يعمل محليًا بالكامل ولا يرسل "
           "الكود أو النتائج إلى أي جهة خارجية. إذا كان الكود المفحوص يعالج بيانات شخصية، فإن ثغرات "
           "الذاكرة أو تنفيذ الأوامر قد تفتح بابًا لتسرب تلك البيانات، وهو ما يرتبط بالتزامات نظام حماية "
           "البيانات الشخصية السعودي (PDPL) في حماية البيانات والإبلاغ عن الحوادث. راجع النتائج العالية "
           "والحرجة بعناية أكبر في الأنظمة التي تتعامل مع بيانات العملاء.</div>\n";
    out << "<p class=\"en\">Privacy note (PDPL): this scan runs fully locally and sends nothing out. "
           "If the scanned code handles personal data, memory or command-execution flaws can expose it, "
           "which touches Saudi PDPL duties to protect personal data and report breaches.</p>\n";
    out << "</div>\n</body>\n</html>\n";
    return out.str();
}

bool WriteFile(const std::string& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary);
    if (!out) return false;
    out << content;
    return static_cast<bool>(out);
}

void PrintUsage() {
    std::cout
        << "San3 Insani SAST " << kVersion << " — native C++ scanner with Arabic executive reporting\n\n"
        << "Usage: san3_sast [target] [options]\n"
        << "  target                 File or directory to scan (default: .)\n"
        << "  --format <fmt>         text | json | html | both   (default: text)\n"
        << "                         both = JSON + HTML files; requires --output <prefix>\n"
        << "  --output <path>        Write the report to a file instead of stdout\n"
        << "  --fail-on <severity>   low | medium | high | critical (default: low)\n"
        << "  --exclude <substring>  Skip paths containing this substring (repeatable)\n"
        << "  --config <path>        Config file: disable/enable rules, severity.<rule>,\n"
        << "                         fail_on, exclude (see san3.example.conf)\n"
        << "  --disable-rule <id>    Disable one rule (repeatable; see --list-rules)\n"
        << "  --list-rules           Print all rules with severity and CWE, then exit\n"
        << "  --version              Print version\n"
        << "  --help                 Print this help\n\n"
        << "Exit codes: 0 = clean or below --fail-on threshold\n"
        << "            1 = findings at or above the threshold\n"
        << "            2 = usage or I/O error\n"
        << "Suppress a line with a trailing comment: // san3: ignore [rule]\n";
}

void PrintRules() {
    std::cout << "San3 Insani SAST " << kVersion << " — " << Rules().size() << " rules\n";
    for (const Rule& rule : Rules()) {
        std::cout << rule.id << "\t" << SeverityName(rule.severity) << "\t"
                  << rule.cwe << "\t" << rule.message_en << "\n";
    }
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string target = ".";
    std::string format = "text";
    std::string output;
    Severity fail_on = Severity::kLow;
    bool fail_on_from_cli = false;
    std::vector<std::string> excludes;
    std::string config_path;
    Config config;
    bool target_set = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto need_value = [&](const char* flag) -> const char* {
            if (i + 1 >= argc) {
                std::cerr << "error: " << flag << " requires a value\n";
                return nullptr;
            }
            return argv[++i];
        };
        if (arg == "--help" || arg == "-h") {
            PrintUsage();
            return 0;
        } else if (arg == "--version") {
            std::cout << "san3-insani-sast " << kVersion << "\n";
            return 0;
        } else if (arg == "--list-rules") {
            PrintRules();
            return 0;
        } else if (arg == "--config") {
            const char* v = need_value("--config");
            if (!v) return 2;
            config_path = v;
        } else if (arg == "--disable-rule") {
            const char* v = need_value("--disable-rule");
            if (!v) return 2;
            if (!IsKnownRule(v)) {
                std::cerr << "error: unknown rule '" << v << "' (see --list-rules)\n";
                return 2;
            }
            config.disabled.insert(v);
        } else if (arg == "--format") {
            const char* v = need_value("--format");
            if (!v) return 2;
            format = v;
            if (format != "text" && format != "json" && format != "html" && format != "both") {
                std::cerr << "error: unknown --format '" << format << "'\n";
                return 2;
            }
        } else if (arg == "--output") {
            const char* v = need_value("--output");
            if (!v) return 2;
            output = v;
        } else if (arg == "--fail-on") {
            const char* v = need_value("--fail-on");
            if (!v) return 2;
            if (!ParseSeverity(v, &fail_on)) {
                std::cerr << "error: unknown --fail-on severity '" << v << "'\n";
                return 2;
            }
            fail_on_from_cli = true;
        } else if (arg == "--exclude") {
            const char* v = need_value("--exclude");
            if (!v) return 2;
            excludes.emplace_back(v);
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "error: unknown option '" << arg << "'\n";
            return 2;
        } else if (!target_set) {
            target = arg;
            target_set = true;
        } else {
            std::cerr << "error: unexpected extra argument '" << arg << "'\n";
            return 2;
        }
    }

    if (format == "both" && output.empty()) {
        std::cerr << "error: --format both requires --output <prefix>\n";
        return 2;
    }

    if (!config_path.empty()) {
        std::string error;
        if (!LoadConfig(config_path, &config, &error)) {
            std::cerr << "error: " << error << "\n";
            return 2;
        }
        // CLI --fail-on wins over the config file; excludes accumulate.
        if (!fail_on_from_cli && config.has_fail_on) fail_on = config.fail_on;
        excludes.insert(excludes.end(), config.excludes.begin(), config.excludes.end());
    }

    std::error_code ec;
    if (!fs::exists(target, ec)) {
        std::cerr << "error: target does not exist: " << target << "\n";
        return 2;
    }

    auto start = std::chrono::steady_clock::now();
    std::vector<Finding> findings;
    ScanStats stats;

    if (fs::is_directory(target)) {
        for (auto it = fs::recursive_directory_iterator(
                 target, fs::directory_options::skip_permission_denied, ec);
             it != fs::recursive_directory_iterator(); it.increment(ec)) {
            if (ec) { ec.clear(); continue; }
            const fs::path p = it->path();
            if (it->is_directory(ec)) {
                if (IsExcludedDir(p.filename().string()) || PathMatchesExclude(p, excludes)) {
                    it.disable_recursion_pending();
                }
                continue;
            }
            if (!it->is_regular_file(ec)) continue;
            if (!HasSourceExtension(p)) continue;
            if (PathMatchesExclude(p, excludes)) { ++stats.files_skipped; continue; }
            ScanFile(p, &findings, &stats, config);
        }
    } else if (fs::is_regular_file(target)) {
        ScanFile(target, &findings, &stats, config);
    } else {
        std::cerr << "error: target is not a file or directory: " << target << "\n";
        return 2;
    }

    stats.duration_ms =
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();

    std::sort(findings.begin(), findings.end(), [](const Finding& a, const Finding& b) {
        if (a.file != b.file) return a.file < b.file;
        if (a.line != b.line) return a.line < b.line;
        return a.column < b.column;
    });

    bool ok = true;
    if (format == "both") {
        ok = WriteFile(output + ".json", JsonReport(findings, stats, target)) &&
             WriteFile(output + ".html", HtmlReport(findings, stats, target));
        if (ok) std::cout << TextReport(findings, stats, target);
    } else {
        std::string report = (format == "json") ? JsonReport(findings, stats, target)
                             : (format == "html") ? HtmlReport(findings, stats, target)
                                                  : TextReport(findings, stats, target);
        if (output.empty()) {
            std::cout << report;
        } else {
            ok = WriteFile(output, report);
        }
    }
    if (!ok) {
        std::cerr << "error: could not write report to " << output << "\n";
        return 2;
    }

    for (const Finding& f : findings) {
        if (f.severity >= fail_on) return 1;
    }
    return 0;
}
