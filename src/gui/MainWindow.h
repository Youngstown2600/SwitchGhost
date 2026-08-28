#pragma once
#include "switchghost/AuditPipeline.h"
#include "switchghost/Baseline.h"
#include "switchghost/ExploitEngine.h"
#include "switchghost/LabHarness.h"
#include "switchghost/PcapAnalyzer.h"
#include "switchghost/SipRegistrar.h"
#include <QMainWindow>
#include <QString>
#include <optional>
#include <string>

class QCheckBox; class QComboBox; class QLineEdit; class QLabel; class QPlainTextEdit; class QProgressBar; class QPushButton; class QSpinBox; class QStackedWidget;

auto hackerStyleSheet() -> QString;

class MainWindow final : public QMainWindow {
public:
    MainWindow();
private:
    QWidget* buildAuditPage();
    QWidget* buildAssaultPage();
    QWidget* buildLabPage();
    QWidget* buildExtensionPage();
    QWidget* buildPcapPage();
    QWidget* buildSipPage();
    QWidget* buildBaselinePage();
    QWidget* buildReportPage();
    QWidget* statCard(const QString& title,QLabel*& value,const QString& objectName);
    void applyProfileUi();
    void runAudit();
    void runAssault();
    void runLab();
    void browseLabEvidence();
    void runVulnIntel();
    void runApplicabilityValidation();
    void runExtensionEnum();
    void runPcap();
    void browsePcap();
    void saveBaseline();
    void loadAndDiffBaseline();
    void browseBaseline();
    void saveReport();
    void registerSip(bool unregisterOnly=false);
    void setBusy(bool busy,const QString& text={});
    switchghost::AuditOptions auditOptions() const;
    switchghost::SipCredentials sipCredentials() const;

    QStackedWidget* pages_{};
    QLineEdit *host_{},*auditUser_{};
    QSpinBox *port_{},*tlsPort_{},*extFirst_{},*extLast_{};
    QComboBox *transport_{},*profile_{};
    QCheckBox *parser_{},*resilience_{},*tls_{},*vulns_{},*extensions_{},*rewrite_{},*topology_{},*authAnalysis_{},*useSipHint_{};
    QPushButton *run_{},*save_{},*vulnIntelRun_{},*vulnValidateRun_{};
    QPlainTextEdit *report_{},*liveLog_{},*vulnIntelOutput_{};
    QProgressBar* progress_{};
    QLabel *high_{},*warn_{},*pass_{},*info_{},*phase_{},*sipStatus_{},*fingerprintSummary_{};

    QLineEdit *assaultHost_{},*assaultUser_{};
    QSpinBox *assaultPort_{},*assaultExtFirst_{},*assaultExtLast_{};
    QComboBox* assaultTransport_{};
    QCheckBox* assaultExtensions_{};
    QPlainTextEdit* assaultOutput_{};
    QPushButton* assaultRun_{};
    QLabel* assaultScore_{};

    QLineEdit *labHost_{},*labId_{},*labEvidence_{},*labUser_{};
    QSpinBox *labPort_{},*labTlsPort_{};
    QComboBox* labTransport_{};
    QCheckBox *labConfirm_{},*labPcap_{},*labIntel_{},*labDigest_{},*labState_{},*labRegistrar_{},*labParser_{},*labRewrite_{};
    QPlainTextEdit* labOutput_{};
    QPushButton* labRun_{};
    QLabel* labHealth_{};

    QLineEdit *enumHost_{};
    QSpinBox *enumPort_{},*enumFirst_{},*enumLast_{},*enumDelay_{};
    QComboBox* enumTransport_{};
    QPlainTextEdit* enumOutput_{};
    QPushButton* enumRun_{};

    QLineEdit *pcapPath_{};
    QPlainTextEdit* pcapOutput_{};
    QPushButton* pcapRun_{};

    QLineEdit *baselinePath_{};
    QPlainTextEdit* baselineOutput_{};
    QPushButton *baselineSave_{},*baselineDiff_{};

    QLineEdit *sipDomain_{},*sipRegistrar_{},*sipUser_{},*sipAuth_{},*sipPass_{},*sipDisplay_{};
    QSpinBox* sipPort_{};
    QComboBox* sipTransport_{};
    QPushButton *sipRegister_{},*sipUnregister_{};
    bool sipRegistered_{false};
    std::optional<switchghost::AuditResult> lastAudit_;
    std::string lastReport_;
};
