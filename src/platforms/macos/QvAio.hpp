#pragma once
#include <QDir>

bool PrepareAioProfile(const QString &base);
void CopyAioNodes(const QDir &old, const QDir &destination);

bool IsQvAio();
