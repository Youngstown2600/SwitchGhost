#include "MainWindow.h"
#include <QApplication>
#include <QFontDatabase>
#include <QIcon>
#include <QPainter>
#include <QPixmap>
#include <QPen>

static QIcon telecomIcon(){
    QPixmap px(128,128);px.fill(Qt::transparent);QPainter p(&px);p.setRenderHint(QPainter::Antialiasing,true);
    p.setPen(QPen(QColor("#173b28"),3));p.setBrush(QColor("#05090b"));p.drawRoundedRect(QRectF(5,5,118,118),18,18);
    QPen trace(QColor("#43ff88"),6,Qt::SolidLine,Qt::RoundCap,Qt::RoundJoin);p.setPen(trace);p.setBrush(Qt::NoBrush);
    // Telecom switch / cross-connect core.
    p.drawRoundedRect(QRectF(44,38,40,52),7,7);p.drawLine(QPointF(52,50),QPointF(76,50));p.drawLine(QPointF(52,64),QPointF(76,64));p.drawLine(QPointF(52,78),QPointF(76,78));
    // Trunk lines and nodes.
    for(int y: {45,64,83}){p.drawLine(QPointF(18,y),QPointF(44,y));p.drawLine(QPointF(84,y),QPointF(110,y));p.setBrush(QColor("#05090b"));p.drawEllipse(QPointF(16,y),5,5);p.drawEllipse(QPointF(112,y),5,5);p.setBrush(Qt::NoBrush);}
    // Signal-wave crown gives it the telecom/radio identity.
    QPen wave(QColor("#42c6ff"),4,Qt::SolidLine,Qt::RoundCap);p.setPen(wave);p.drawArc(QRectF(36,13,56,31),25*16,130*16);p.drawArc(QRectF(46,20,36,20),25*16,130*16);
    p.end();return QIcon(px);
}

int main(int argc,char**argv){
    QApplication app(argc,argv);QApplication::setApplicationName("SwitchGhost");QApplication::setApplicationVersion("0.6.0");app.setWindowIcon(telecomIcon());auto fonts=QFontDatabase::families();if(fonts.contains("DejaVu Sans Mono"))app.setFont(QFont("DejaVu Sans Mono",10));MainWindow w;w.setWindowIcon(app.windowIcon());w.show();return app.exec();
}
