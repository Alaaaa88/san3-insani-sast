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
#include <regex>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr const char* kVersion = "1.1.0";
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
    };
    return rules;
}

struct Finding {
    std::string file;
    int line = 0;
    int column = 0;
    const Rule* rule = nullptr;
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

std::string Trim(const std::string& s) {
    std::size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    std::size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    std::string out = s.substr(b, e - b);
    if (out.size() > 160) out = out.substr(0, 157) + "...";
    return out;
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

void ScanFile(const fs::path& path, std::vector<Finding>* findings, ScanStats* stats) {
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
        // Word-boundary call site: strcpy( — never matches inside
        // <filesystem>, strcpy_s, my_strcpy, or a pattern table string
        // (strings are already blanked).
        std::regex re("\\b" + rule.id + "\\s*\\(");
        for (std::size_t ln = 0; ln < strip_lines.size(); ++ln) {
            const std::string& line = strip_lines[ln];
            auto begin = std::sregex_iterator(line.begin(), line.end(), re);
            for (auto it = begin; it != std::sregex_iterator(); ++it) {
                std::size_t col = static_cast<std::size_t>(it->position());
                // Member call (obj.system() is not the C library function.
                if (col > 0 && line[col - 1] == '.') continue;
                if (col > 1 && line[col - 2] == '-' && line[col - 1] == '>') continue;
                if (IsSuppressed(orig_lines[ln], rule.id)) continue;
                Finding f;
                f.file = path.string();
                f.line = static_cast<int>(ln) + 1;
                f.column = static_cast<int>(col) + 1;
                f.rule = &rule;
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
    for (const Finding& f : findings) counts[static_cast<int>(f.rule->severity)]++;
    return counts;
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
        out << "[" << SeverityName(f.rule->severity) << "] " << f.rule->id
            << " (" << f.rule->cwe << ") " << f.file << ":" << f.line << ":" << f.column << "\n";
        out << "    " << f.snippet << "\n";
        out << "    " << f.rule->message_en << "\n";
        out << "    Fix / الإصلاح: " << f.rule->remediation_en << "\n";
    }
    out << "\n---------------------------------------------------\n";
    out << "Findings / النتائج: " << findings.size()
        << " (critical/حرجة " << counts[3] << ", high/عالية " << counts[2]
        << ", medium/متوسطة " << counts[1] << ", low/منخفضة " << counts[0] << ")\n";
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
    out << "  \"findings\": [";
    for (std::size_t i = 0; i < findings.size(); ++i) {
        const Finding& f = findings[i];
        out << (i ? "," : "") << "\n    {\n";
        out << "      \"rule\": \"" << JsonEscape(f.rule->id) << "\",\n";
        out << "      \"severity\": \"" << SeverityName(f.rule->severity) << "\",\n";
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

    out << "<h2>التفاصيل | Findings</h2>\n<table>\n<tr><th>الخطورة<br>Severity</th>"
           "<th>القاعدة<br>Rule</th><th>الموضع<br>Location</th><th>الكود<br>Snippet</th>"
           "<th>التفسير والإصلاح<br>Why &amp; fix</th></tr>\n";
    for (const Finding& f : findings) {
        out << "<tr><td class=\"" << SeverityName(f.rule->severity) << "\">"
            << SeverityArabic(f.rule->severity) << "<br>" << SeverityName(f.rule->severity) << "</td>";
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
        << "  --version              Print version\n"
        << "  --help                 Print this help\n\n"
        << "Exit codes: 0 = clean or below --fail-on threshold\n"
        << "            1 = findings at or above the threshold\n"
        << "            2 = usage or I/O error\n"
        << "Suppress a line with a trailing comment: // san3: ignore [rule]\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string target = ".";
    std::string format = "text";
    std::string output;
    Severity fail_on = Severity::kLow;
    std::vector<std::string> excludes;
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
            ScanFile(p, &findings, &stats);
        }
    } else if (fs::is_regular_file(target)) {
        ScanFile(target, &findings, &stats);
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
        if (f.rule->severity >= fail_on) return 1;
    }
    return 0;
}
