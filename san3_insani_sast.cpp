#include <iostream>
#include <vector>
#include <string>
#include <chrono>
#include <fstream>
#include <sstream>
#include <filesystem>

namespace fs = std::filesystem;

// هيكل لتخزين معلومات الثغرة المكتشفة
struct VulnerabilityRecord {
    std::string file_path;
    int line_number;
    std::string pattern;
};

class San3InsaniCompleteEngine {
private:
    std::vector<std::string> dangerous_patterns;
    std::vector<VulnerabilityRecord> findings;

public:
    San3InsaniCompleteEngine() {
        // توقيعات الدوال الخطيرة التي تسبب تجاوز الذاكرة والثغرات الحرجة
        dangerous_patterns = { 
            "strcpy", "strcat", "sprintf", "gets", 
            "memcpy", "system", "popen", "scanf" 
        };
    }

    // فحص ملف فردي سطر بسطر
    void ScanSingleFile(const std::string& filepath) {
        std::ifstream file(filepath);
        if (!file.is_open()) return;

        std::string line;
        int line_number = 0;

        while (std::getline(file, line)) {
            line_number++;
            for (const auto& pattern : dangerous_patterns) {
                if (line.find(pattern) != std::string::npos) {
                    findings.push_back({filepath, line_number, pattern});
                }
            }
        }
        file.close();
    }
    
    // فحص المسار (سواء كان ملفاً مفرداً أو مجلداً كاملاً بشكل تكراري)
    void ScanPath(const std::string& target_path) {
        findings.clear();
        auto start_time = std::chrono::high_resolution_clock::now();

        if (fs::is_directory(target_path)) {
            for (auto const& dir_entry : fs::recursive_directory_iterator(target_path)) {
                if (dir_entry.is_regular_file()) {
                    std::string ext = dir_entry.path().extension().string();
                    if (ext == ".cpp" || ext == ".c" || ext == ".h" || ext == ".hpp" || ext == ".py" || ext == ".js") {
                        ScanSingleFile(dir_entry.path().string());
                    }
                }
            }
        } else if (fs::is_regular_file(target_path)) {
            ScanSingleFile(target_path);
        }

        auto end_time = std::chrono::high_resolution_clock::now();
        std::chrono::duration<double, std::milli> duration = end_time - start_time;

        PrintResults(duration.count());
        ExportJsonReport("security_audit_report.json");
        ExportHtmlReport("security_audit_report.html");
    }

    // طباعة النتائج في سطر الأوامر بشكل احترافي
    void PrintResults(double duration_ms) {
        std::cout << "\n===================================================\n";
        std::cout << "     SAN3 INSANI - COMPREHENSIVE SECURITY REPORT   \n";
        std::cout << "===================================================\n";
        for (const auto& f : findings) {
            std::cout << "[!] File: " << f.file_path << " | Line: " << f.line_number 
                      << "\n    Risk Pattern: [" << f.pattern << "]\n";
        }
        std::cout << "---------------------------------------------------\n";
        std::cout << "[SUCCESS] Scan finished in " << duration_ms << " ms.\n";
        std::cout << "[SUMMARY] Total Vulnerabilities Found: " << findings.size() << "\n";
        std::cout << "===================================================\n";
    }

    // تصدير التقرير بصيغة JSON رسمية
    void ExportJsonReport(const std::string& report_path) {
        std::ofstream report(report_path);
        if (!report.is_open()) return;

        report << "{\n  \"engine\": \"San3 Insani SAST\",\n  \"vulnerabilities\": [\n";
        for (size_t i = 0; i < findings.size(); ++i) {
            report << "    {\n";
            report << "      \"file\": \"" << findings[i].file_path << "\",\n";
            report << "      \"line\": " << findings[i].line_number << ",\n";
            report << "      \"pattern\": \"" << findings[i].pattern << "\"\n";
            report << "    }" << (i == findings.size() - 1 ? "" : ",") << "\n";
        }
        report << "  ]\n}\n";
        report.close();
    }

    // توليد تقرير HTML تفاعلي وعالي الاحترافية (Executive Dashboard)
    void ExportHtmlReport(const std::string& html_path) {
        std::ofstream html(html_path);
        if (!html.is_open()) return;

        html << "<!DOCTYPE html>\n<html lang=\"ar\" dir=\"rtl\">\n<head>\n";
        html << "<meta charset=\"UTF-8\">\n<title>تقرير التدقيق الأمني - صنع إنساني</title>\n";
        html << "<style>\n";
        html << "body { font-family: 'Segoe UI', Tahoma, sans-serif; background-color: #0f172a; color: #f8fafc; margin: 0; padding: 20px; }\n";
        html << ".container { max-width: 900px; margin: auto; background: #1e293b; padding: 30px; border-radius: 12px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }\n";
        html << "h1 { color: #38bdf8; text-align: center; border-bottom: 2px solid #334155; padding-bottom: 15px; }\n";
        html << ".summary { background: #334155; padding: 15px; border-radius: 8px; margin-bottom: 20px; font-size: 18px; }\n";
        html << "table { width: 100%; border-collapse: collapse; margin-top: 15px; }\n";
        html << "th, td { padding: 12px; text-align: right; border-bottom: 1px solid #475569; }\n";
        html << "th { background: #0284c7; color: white; }\n";
        html << "tr:hover { background: #334155; }\n";
        html << ".badge { background: #ef4444; color: white; padding: 4px 8px; border-radius: 4px; font-weight: bold; }\n";
        html << "</style>\n</head>\n<body>\n";
        html << "<div class=\"container\">\n";
        html << "<h1>🛡️ تقرير الأمان السيبراني - صنع إنساني (San3 Insani)</h1>\n";
        html << "<div class=\"summary\">\n";
        html << "إجمالي الثغرات والمخاطر المكتشفة: <span class=\"badge\">" << findings.size() << "</span>\n";
        html << "</div>\n";
        html << "<table>\n<tr><th>المسار / الملف</th><th>رقم السطر</th><th>النمط المكتشف (Risk Pattern)</th></tr>\n";
        
        for (const auto& f : findings) {
            html << "<tr><td>" << f.file_path << "</td><td>" << f.line_number << "</td><td><code>" << f.pattern << "</code></td></tr>\n";
        }
        
        html << "</table>\n</div>\n</body>\n</html>\n";
        html.close();
        std::cout << "[*] Professional HTML Executive Report saved to: " << html_path << "\n";
    }
};

int main(int argc, char* argv[]) {
    std::cout << "===================================================\n";
    std::cout << "   SAN3 INSANI (صنع إنساني) - SECURE ENTERPRISE   \n";
    std::cout << "===================================================\n";

    std::string target = "."; // الافتراضي هو المجلد الحالي
    if (argc > 1) {
        target = argv[1];
    }

    San3InsaniCompleteEngine engine;
    engine.ScanPath(target);

    return 0;
}