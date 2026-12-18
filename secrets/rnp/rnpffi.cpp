/*
 * Copyright (C) 2026 Damien Caliste.
 * Contact: Damien Caliste <dcaliste@free.fr>
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#include "rnp_p.h"
#include "rnpffi.h"

#include <QTemporaryDir>

#include <QDateTime>
#include <QRegularExpression>
#include <limits>

#include <Secrets/secretmanager.h>
#include <Secrets/interactionrequest.h>

using namespace Sailfish::Crypto;

RnpFfi::RnpFfi(Rnp *rnp)
    : CryptoPlugin()
    , m_rnp(rnp)
{
    qCDebug(lcSailfishCryptoPlugin) << "New RNP ffi" << rnp;
}

RnpFfi::~RnpFfi()
{
}

Result RnpFfi::generateRandomData(quint64 callerIdent,
                                  const QString &csprngEngineName,
                                  quint64 numberBytes,
                                  const QVariantMap &customParameters,
                                  QByteArray *randomData)
{
    Q_UNUSED(callerIdent);
    Q_UNUSED(csprngEngineName);
    Q_UNUSED(numberBytes);
    Q_UNUSED(customParameters);
    Q_UNUSED(randomData);
    return Result(Result::OperationNotSupportedError,
                  QStringLiteral("The RNP plugin doesn't support generation of random data."));
}

Result RnpFfi::seedRandomDataGenerator(quint64 callerIdent,
                                       const QString &csprngEngineName,
                                       const QByteArray &seedData,
                                       double entropyEstimate,
                                       const QVariantMap &customParameters)
{
    Q_UNUSED(callerIdent);
    Q_UNUSED(csprngEngineName);
    Q_UNUSED(seedData);
    Q_UNUSED(entropyEstimate);
    Q_UNUSED(customParameters);
    return Result(Result::OperationNotSupportedError,
                  QStringLiteral("The RNP plugin doesn't support generation of random data."));
}

Result RnpFfi::generateInitializationVector(CryptoManager::Algorithm algorithm,
                                            CryptoManager::BlockMode blockMode,
                                            int keySize,
                                            const QVariantMap &customParameters,
                                            QByteArray *generatedIV)
{
    Q_UNUSED(algorithm);
    Q_UNUSED(blockMode);
    Q_UNUSED(keySize);
    Q_UNUSED(customParameters);
    Q_UNUSED(generatedIV);
    return Result(Result::OperationNotSupportedError,
                  QStringLiteral("The RNP plugin doesn't support generation of initialisation vector."));
}

// Parses an expiration as rnp_cfg::get_expiration() of the rnp tools.
static qulonglong expirationSeconds(const QString &value, bool *ok)
{
    *ok = false;
    static const QRegularExpression date(QStringLiteral("\\A([0-9]{4})[-/.]([0-9]{2})[-/.]([0-9]{2})\\z"));
    static const QRegularExpression delta(QStringLiteral("\\A([0-9]+)([hdwmy]?)\\z"),
                                          QRegularExpression::CaseInsensitiveOption);
    QRegularExpressionMatch match = date.match(value);
    if (match.hasMatch()) {
        // Local midnight at the start of that day, after now. Where
        // daylight saving time starts at midnight, 01:00 as mktime().
        const QDate day(match.captured(1).toInt(), match.captured(2).toInt(),
                        match.captured(3).toInt());
        if (!day.isValid())
            return 0;
        QDateTime midnight(day, QTime(0, 0));
        if (!midnight.isValid())
            midnight = QDateTime(day, QTime(1, 0));
        const qint64 at = midnight.toMSecsSinceEpoch() / 1000;
        const qint64 now = QDateTime::currentMSecsSinceEpoch() / 1000;
        *ok = at > now;
        return *ok ? qulonglong(at - now) : 0;
    }
    match = delta.match(value);
    if (!match.hasMatch())
        return 0;
    const qulonglong number = match.captured(1).toULongLong(ok);
    if (!*ok || number > std::numeric_limits<uint32_t>::max()) {
        *ok = false;
        return 0;
    }
    const QString unit = match.captured(2).toLower();
    switch (unit.isEmpty() ? 0 : unit.at(0).toLatin1()) {
    case 'h': return number * 60 * 60;
    case 'd': return number * 60 * 60 * 24;
    case 'w': return number * 60 * 60 * 24 * 7;
    case 'm': return number * 60 * 60 * 24 * 31;
    case 'y': return number * 60 * 60 * 24 * 365;
    default: return number;
    }
}

// Keys follow librnp's defaults: RSA, 3072 bits unless a larger size
// is asked for, expiring after two years.
static Result generationParameters(const KeyPairGenerationParameters &kpgParams,
                                   uint32_t *bits, qint64 *expiration)
{
    if (kpgParams.keyPairType() == KeyPairGenerationParameters::KeyPairCustom) {
        *bits = 3072;
    } else if (kpgParams.keyPairType() == KeyPairGenerationParameters::KeyPairRsa) {
        RsaKeyPairGenerationParameters rkpgp(kpgParams);
        if (rkpgp.modulusLength() < 3072 || rkpgp.modulusLength() > 4096
            || rkpgp.publicExponent() != 65537 || rkpgp.numberPrimes() != 2) {
            return Result(Result::CryptoPluginKeyGenerationError,
                          QStringLiteral("unsupported RSA parameters."));
        }
        *bits = rkpgp.modulusLength();
    } else {
        return Result(Result::CryptoPluginKeyGenerationError,
                      QStringLiteral("unsupported key pair algorithm."));
    }

    // As rnpkeys --expiration: a date (yyyy-mm-dd), or a number of
    // seconds, hours, days, weeks, months of 31 days or years of 365
    // days (60, 20h, 30d, 2w, 6m, 1y); 0 for a key that does not expire.
    *expiration = -1;
    const QVariantMap custom = kpgParams.customParameters();
    QVariantMap::ConstIterator expire = custom.constFind("expire");
    if (expire != custom.constEnd()) {
        bool ok = false;
        qulonglong seconds = 0;
        if (expire->type() == QVariant::String) {
            seconds = expirationSeconds(expire->toString(), &ok);
        } else if (expire->type() == QVariant::Int || expire->type() == QVariant::LongLong) {
            const qlonglong value = expire->toLongLong(&ok);
            ok = ok && value >= 0;
            seconds = qulonglong(value);
        } else if (expire->type() == QVariant::UInt || expire->type() == QVariant::ULongLong) {
            seconds = expire->toULongLong(&ok);
        }
        // The key must expire within OpenPGP's 32-bit timestamps: librnp
        // adds creation and expiration in 32 bits when it verifies.
        const qulonglong now = qulonglong(QDateTime::currentMSecsSinceEpoch() / 1000);
        if (!ok || now + seconds > std::numeric_limits<uint32_t>::max()) {
            return Result(Result::CryptoPluginKeyGenerationError,
                          QStringLiteral("invalid expire custom parameter."));
        }
        *expiration = qint64(seconds);
    }
    return Result();
}

// With a repeat instruction, asks for a new passphrase twice.
static Result askPassphrase(const QString &instruction, const QString &repeat,
                            QByteArray *passphrase)
{
    Sailfish::Secrets::SecretManager secretManager;
    Sailfish::Secrets::InteractionParameters::PromptText prompt;
    Sailfish::Secrets::InteractionParameters uiParams;
    if (!repeat.isEmpty()) {
        uiParams.setOperation(Sailfish::Secrets::InteractionParameters::CreatePassword);
        prompt.setNewInstruction(instruction);
        prompt.setRepeatInstruction(repeat);
    } else {
        prompt.setInstruction(instruction);
    }
    uiParams.setPromptText(prompt);
    uiParams.setInputType(Sailfish::Secrets::InteractionParameters::AlphaNumericInput);
    uiParams.setEchoMode(Sailfish::Secrets::InteractionParameters::PasswordEcho);

    Sailfish::Secrets::InteractionRequest request;
    request.setInteractionParameters(uiParams);
    request.setManager(&secretManager);
    request.startRequest();
    request.waitForFinished();
    if (request.result().code() != Sailfish::Secrets::Result::Succeeded) {
        return Result(Result::CryptoPluginKeyGenerationError,
                      request.result().errorMessage());
    }
    *passphrase = request.userInput();
    return Result();
}

Result RnpFfi::generateKey(const Key &keyTemplate,
                           const KeyPairGenerationParameters &kpgParams,
                           const KeyDerivationParameters &skdfParams,
                           const QVariantMap &customParameters,
                           Key *key)
{
    Q_UNUSED(skdfParams);
    Q_UNUSED(customParameters);

    if (keyTemplate.collectionName().isEmpty()) {
        QTemporaryDir tmp;
        if (!tmp.isValid()) {
            return Result(Result::CryptoPluginKeyGenerationError,
                          QStringLiteral("cannot create temporary directory: %1.").arg(tmp.errorString()));
        }
        Result result; // = generateKey(keyTemplate, kpgParams, key, tmp.path());
        if (result.code() == Result::Succeeded) {
            tmp.setAutoRemove(false);
        }
        return result;
    } else {
        if (keyTemplate.filterData("Ephemeral-Home").isEmpty()) {
            return Result(Result::CryptoPluginKeyGenerationError,
                          QStringLiteral("cannot create subkey for %1: no home in template.").arg(keyTemplate.collectionName()));
        }
        // return generateSubkey(keyTemplate, kpgParams,
        //                       key, keyTemplate.filterData("Ephemeral-Home"));
        return Result();
    }
}

Result RnpFfi::generateAndStoreKey(const Key &keyTemplate,
                                   const KeyPairGenerationParameters &kpgParams,
                                   const KeyDerivationParameters &skdfParams,
                                   const QVariantMap &customParameters,
                                   Key *keyMetadata)
{
    Q_UNUSED(skdfParams);
    Q_UNUSED(customParameters);

    uint32_t bits = 0;
    qint64 expiration = -1;
    Result check = generationParameters(kpgParams, &bits, &expiration);
    if (check.code() != Result::Succeeded) {
        return check;
    }
    // Saving would replace a keyring file that could not be read.
    if (!m_rnp->publicKeyring().isValid() || !m_rnp->secretKeyring().isValid()) {
        return Result(Result::StorageError,
                      QStringLiteral("failed to open keyrings at path '%1' and '%2'.")
                      .arg(m_rnp->publicKeyring().path())
                      .arg(m_rnp->secretKeyring().path()));
    }

    const QVariantMap params = kpgParams.customParameters();
    QByteArray passphrase;
    QString fp;
    if (keyTemplate.collectionName().isEmpty()
        || keyTemplate.collectionName().compare("import") == 0) {
        const QString name = params.value("name").toString();
        const QString email = params.value("email").toString();
        if (name.isEmpty() || email.isEmpty()) {
            return Result(Result::CryptoPluginKeyGenerationError,
                          QStringLiteral("missing name or email custom parameter."));
        }
        const QString userId = QStringLiteral("%1 <%2>").arg(name, email);
        // An empty passphrase leaves the key unprotected; in the dialog
        // the user enters it twice.
        if (params.contains("passphrase")) {
            passphrase = params.value("passphrase").toByteArray();
            // librnp takes the passphrase up to the first NUL.
            if (passphrase.contains('\0')) {
                passphrase.fill('x');
                return Result(Result::CryptoPluginKeyGenerationError,
                              QStringLiteral("invalid passphrase custom parameter."));
            }
        } else if (!params.value("emptyPassphrase").toBool()) {
            check = askPassphrase(QStringLiteral("Choose a passphrase for the key of %1").arg(userId),
                                  QStringLiteral("Repeat the passphrase for the key of %1").arg(userId),
                                  &passphrase);
            if (check.code() != Result::Succeeded) {
                return check;
            }
        }
        fp = m_rnp->generateKey(userId, bits, expiration, passphrase);
    } else {
        Rnp::Key primary = m_rnp->publicKeyring().key(keyTemplate.collectionName());
        if (!primary.hasSecret()
            || primary.keyid().compare(keyTemplate.collectionName(), Qt::CaseInsensitive)) {
            return Result(Result::InvalidKeyIdentifier,
                          QStringLiteral("cannot retrieve secret key %1.").arg(keyTemplate.collectionName()));
        }
        if (primary.isProtected()) {
            check = askPassphrase(QStringLiteral("Unlock key %1 to add a subkey")
                                  .arg(primary.fingerprint().right(8)), QString(), &passphrase);
            if (check.code() != Result::Succeeded) {
                return check;
            }
        }
        fp = m_rnp->generateSubkey(primary, bits, expiration, passphrase);
    }
    passphrase.fill('x'); // Erase the passphrase from memory.
    if (fp.isEmpty()) {
        return Result(Result::CryptoPluginKeyGenerationError,
                      QStringLiteral("cannot generate key."));
    }
    *keyMetadata = m_rnp->publicKeyring().fromFingerprint(fp).toCryptoKey(name());

    return Result();
}

// Result RnpFfi::downloadKey(const QString &fingerprint,
//                            const QStringList &urls,
//                            Key *importedKey,
//                            const QString &home)
// {
    // GPGmeContext ctx(m_protocol, home);
    // if (!ctx) {
    //     return Result(Result::StorageError, ctx.error());
    // }
    // GPGmeKey gkey(ctx, fingerprint);

    // for (QStringList::ConstIterator it = urls.constBegin();
    //      it != urls.constEnd(); it++) {
    //     QProcess gpgProcess;
    //     QStringList arguments;
    //     arguments << "--batch" << "--no-tty";
    //     if (!it->isEmpty()) {
    //         arguments << "--keyserver" << *it;
    //     }
    //     if (!gkey) {
    //         arguments << "--recv-keys" << fingerprint;
    //     } else {
    //         arguments << "--refresh" << fingerprint;
    //     }
    //     gpgProcess.start("/usr/bin/gpg2", arguments);
    //     gpgProcess.waitForFinished();
    //     if (gpgProcess.exitStatus() != QProcess::NormalExit) {
    //         switch (gpgProcess.error()) {
    //         case QProcess::FailedToStart:
    //             return Result(Result::CryptoPluginKeyImportError,
    //                           QStringLiteral("Cannot fetch key %1 from %2: failed to start.").arg(fingerprint).arg(*it));
    //         case QProcess::Crashed:
    //             return Result(Result::CryptoPluginKeyImportError,
    //                           QStringLiteral("Cannot fetch key %1 from %2: crashed.").arg(fingerprint).arg(*it));
    //         case QProcess::Timedout:
    //             return Result(Result::CryptoPluginKeyImportError,
    //                           QStringLiteral("Cannot fetch key %1 from %2: timed out.").arg(fingerprint).arg(*it));
    //         default:
    //             return Result(Result::CryptoPluginKeyImportError,
    //                           QStringLiteral("Cannot fetch key %1 from %2.").arg(fingerprint).arg(*it));
    //         }
    //     }
    //     if (gpgProcess.exitCode() == 0) {
    //         GPGmeKey gFetchedKey(ctx, fingerprint);
    //         if (!gFetchedKey) {
    //             return Result(Result::CryptoPluginKeyImportError,
    //                           QStringLiteral("Cannot fetch key %1 from %2: %3.").arg(fingerprint).arg(*it).arg(gFetchedKey.error()));
    //         }
    //         gFetchedKey.toKey(importedKey, name());

    //         return Result();
    //     }
    // }

//     return Result(Result::CryptoPluginKeyImportError,
//                   QStringLiteral("Cannot fetch key %1: not found from any server.").arg(fingerprint));
// }

// Result RnpFfi::importKey(const QByteArray &data,
//                          const QByteArray &passphrase,
//                          const QVariantMap &customParameters,
//                          Key *importedKey,
//                          const QString &home)
// {
//     Q_UNUSED(passphrase);

//     if (customParameters.contains("keyServers")) {
//         QStringList urls = customParameters.value("keyServers").toStringList();
//         if (urls.isEmpty()) {
//             urls << ""; // Will use default servers on empty url.
//         }
        //return downloadKey(data, urls, importedKey, home);
    // }

    // GPGmeContext ctx(m_protocol, home);
    // if (!ctx) {
    //     return Result(Result::StorageError, ctx.error());
    // }

    // GPGmeData gdata(data);
    // if (!gdata) {
    //     return Result(Result::CryptoPluginKeyImportError,
    //                   QStringLiteral("cannot create data: %1.").arg(gdata.error()));
    // }

    // gpgme_error_t err;
    // err = gpgme_op_import(ctx, gdata);
    // if (gpgme_err_code(err) != GPG_ERR_NO_ERROR) {
    //     return Result(Result::CryptoPluginKeyImportError,
    //                   QStringLiteral("cannot import data: %1.").arg(gpgme_strerror(err)));
    // }
    // gpgme_import_result_t result;
    // result = gpgme_op_import_result(ctx);
    // if (!result) {
    //     return Result(Result::CryptoPluginKeyImportError, "cannot get result.");
    // }
    // gpgme_import_status_t status = result->imports;
    // const char *fingerprint = (const char*)0;
    // while (status) {
    //     if (gpgme_err_code(status->result) != GPG_ERR_NO_ERROR) {
    //         return Result(Result::CryptoPluginKeyImportError,
    //                       QStringLiteral("failing importing data: %1.").arg(gpgme_strerror(status->result)));
    //     }
    //     if (!fingerprint) {
    //         fingerprint = status->fpr;
    //     }
    //     status = status->next;
    // }
    // if (!fingerprint) {
    //     return Result(Result::CryptoPluginKeyImportError,
    //                   QStringLiteral("no key in the imported data."));
    // }

    // GPGmeKey gFetchedKey(ctx, fingerprint);
    // if (!gFetchedKey) {
    //     return Result(Result::CryptoPluginKeyImportError,
    //                   QStringLiteral("Cannot import key %1 from data: %2.").arg(fingerprint).arg(gFetchedKey.error()));
    // }
    // gFetchedKey.toKey(importedKey, name());

//     return Result();
// }

Result RnpFfi::importKey(const QByteArray &data,
                         const QByteArray &passphrase,
                         const QVariantMap &customParameters,
                         Key *importedKey)
{
    QTemporaryDir tmp;
    if (!tmp.isValid()) {
        return Result(Result::CryptoPluginKeyImportError,
                      QStringLiteral("cannot create temporary directory: %1.").arg(tmp.errorString()));
    }
    // Result result = importKey(data, passphrase, customParameters, importedKey, tmp.path());
    // if (result.code() == Result::Succeeded) {
    //     tmp.setAutoRemove(false);
    // }
    // return result;
    return Result();
}

Result RnpFfi::importAndStoreKey(const QByteArray &data,
                                 const Key &keyTemplate,
                                 const QByteArray &passphrase,
                                 const QVariantMap &customParameters,
                                 Key *keyMetadata)
{
    Q_UNUSED(keyTemplate);
    Q_UNUSED(passphrase);
    Q_UNUSED(customParameters);

    // Saving would replace a keyring file that could not be read.
    if (!m_rnp->publicKeyring().isValid() || !m_rnp->secretKeyring().isValid()) {
        return Result(Result::StorageError,
                      QStringLiteral("failed to open keyrings at path '%1' and '%2'.")
                      .arg(m_rnp->publicKeyring().path())
                      .arg(m_rnp->secretKeyring().path()));
    }

    const QStringList fingerprints = m_rnp->importKeys(data);
    if (fingerprints.isEmpty()) {
        return Result(Result::CryptoPluginKeyImportError,
                      QStringLiteral("cannot import keys from data."));
    }
    *keyMetadata = m_rnp->publicKeyring().fromFingerprint(fingerprints.first())
        .toCryptoKey(name());

    return Result();
}

Result RnpFfi::storedKey(const Key::Identifier &identifier,
                         Key::Components keyComponents,
                         const QVariantMap &customParameters,
                         Key *key)
{
    Q_UNUSED(customParameters);

    const bool secret = keyComponents & Key::SecretKeyData;
    Rnp::Keyring &keyring = secret ? m_rnp->secretKeyring() : m_rnp->publicKeyring();
    if (!keyring.isValid()) {
        return Result(Result::StorageError,
                      QStringLiteral("failed to open keyring at path '%1'.")
                      .arg(keyring.path()));
    }

    // librnp looks a key up in both keyrings: the key found may
    // lack its secret part.
    Rnp::Key rkey = keyring.fromFingerprint(identifier.name());
    if (!rkey.isValid() || (secret && !rkey.hasSecret())) {
        return Result(Result::InvalidKeyIdentifier,
                      Sailfish::Secrets::Result::InvalidSecretError,
                      QStringLiteral("cannot retrieve key %1.").arg(identifier.name()));
    }
    *key = rkey.toCryptoKey(name());

    return Result();
}

Result RnpFfi::storedKeyIdentifiers(const QString &collectionName,
                                    const QVariantMap &customParameters,
                                    QVector<Key::Identifier> *identifiers)
{
    if (collectionName.compare("import") == 0) {
        // This is a fake collection to allow importation of new keys,
        // see gpgmestorage().
        return Result();
    }

    const QStringList ids = collectionName.isEmpty() ? m_rnp->publicKeyring().keyids() : (QStringList() << collectionName);

    for (const QString &id : ids) {
        Rnp::Key primary = m_rnp->publicKeyring().key(id);
        for (const QString &fp : primary.fingerprints()) {
            identifiers->append(Key::Identifier(fp, id, name()));
        }
    }

    return Result();
}

Result RnpFfi::calculateDigest(const QByteArray &data,
                               CryptoManager::SignaturePadding padding,
                               CryptoManager::DigestFunction digestFunction,
                               const QVariantMap &customParameters,
                               QByteArray *digest)
{
    Q_UNUSED(data);
    Q_UNUSED(padding);
    Q_UNUSED(digestFunction);
    Q_UNUSED(customParameters);
    Q_UNUSED(digest);
    return Result(Result::OperationNotSupportedError,
                  QStringLiteral("The RNP plugin doesn't support diggest."));
}

Result RnpFfi::operation(CryptoManager::Operation operation,
                         const Key &key,
                         const QByteArray &data,
                         const QVariantMap &customParameters,
                         QByteArray *output)
{
    Result::ErrorCode errCode;
    if (operation == CryptoManager::OperationSign) {
        errCode = Result::CryptoPluginSigningError;
    } else if (operation == CryptoManager::OperationEncrypt) {
        errCode = Result::CryptoPluginEncryptionError;
    } else {
        return Result(Result::OperationNotSupportedError,
                      QStringLiteral("Operation not supported by RNP plugin."));
    }

    if (!output) {
        return Result(errCode, QStringLiteral("missing output argument."));
    }
    output->clear();

    if (key.storagePluginName() != name()) {
        return Result(errCode, QStringLiteral("cannot use a non RNP key."));
    }

    Rnp::Key keys[2];
    if (operation == CryptoManager::OperationSign) {
        keys[0] = m_rnp->secretKeyring().key(key);
        *output = m_rnp->sign(data, keys,
                              customParameters.value("With-Armor",
                                                     QVariant(true)).toBool());
        if (output->isEmpty()) {
            return Result(errCode, QStringLiteral("cannot sign data."));
        }
    } else if (operation == CryptoManager::OperationEncrypt) {
        Rnp::Key signers;
        keys[0] = m_rnp->publicKeyring().key(key);
        *output = m_rnp->encrypt(data, keys, &signers,
                                 customParameters.value("With-Armor",
                                                        QVariant(true)).toBool());
        if (output->isEmpty()) {
            return Result(errCode, QStringLiteral("cannot encrypt data."));
        }
    }

    return Result();
}

Result RnpFfi::sign(const QByteArray &data,
                    const Key &key,
                    CryptoManager::SignaturePadding padding,
                    CryptoManager::DigestFunction digestFunction,
                    const QVariantMap &customParameters,
                    QByteArray *signature)
{
    Q_UNUSED(padding);
    Q_UNUSED(digestFunction);

    return operation(CryptoManager::OperationSign,
                     key, data, customParameters, signature);
}

Result RnpFfi::verify(const QByteArray &signature,
                      const QByteArray &data,
                      const Key &key,
                      CryptoManager::SignaturePadding padding,
                      CryptoManager::DigestFunction digestFunction,
                      const QVariantMap &customParameters,
                      CryptoManager::VerificationStatus *verificationStatus)
{
    Q_UNUSED(padding);
    Q_UNUSED(digestFunction);
    Q_UNUSED(customParameters);

    if (!verificationStatus) {
        return Result(Result::CryptoPluginVerificationError,
                      QStringLiteral("missing verificationStatus argument."));
    }
    *verificationStatus = CryptoManager::VerificationStatusUnknown;

    if (key.storagePluginName() != name()) {
        return Result(Result::CryptoPluginVerificationError,
                      QStringLiteral("cannot verify with a non RNP key."));
    }

    const QList<Rnp::Signature> signers = m_rnp->verify(data, signature);
    for (const Rnp::Signature &sig : signers) {
        if (key.collectionName() == sig.keyid &&
            key.name() == sig.fingerprint) {
            if (sig.status == Rnp::Signature::VALID)
                *verificationStatus = CryptoManager::VerificationSucceeded;
            else if (sig.status == Rnp::Signature::EXPIRED)
                *verificationStatus = CryptoManager::VerificationKeyExpired;
            else if (sig.status == Rnp::Signature::KEY_NOT_FOUND)
                *verificationStatus = CryptoManager::VerificationKeyInvalid;
            else if (sig.status == Rnp::Signature::INVALID)
                *verificationStatus = CryptoManager::VerificationFailed;
            return Result();
        }
    }
    return Result();
}

Result RnpFfi::encrypt(const QByteArray &data,
                       const QByteArray &iv,
                       const Key &key,
                       CryptoManager::BlockMode blockMode,
                       CryptoManager::EncryptionPadding padding,
                       const QByteArray &authenticationData,
                       const QVariantMap &customParameters,
                       QByteArray *encrypted,
                       QByteArray *authenticationTag)
{
    Q_UNUSED(iv);
    Q_UNUSED(blockMode);
    Q_UNUSED(padding);
    Q_UNUSED(authenticationData);
    Q_UNUSED(authenticationTag);

    return operation(CryptoManager::OperationEncrypt,
                     key, data, customParameters, encrypted);
}

Result RnpFfi::decrypt(const QByteArray &data,
                       const QByteArray &iv,
                       const Key &key, // or keyreference, i.e. Key(keyName)
                       CryptoManager::BlockMode blockMode,
                       CryptoManager::EncryptionPadding padding,
                       const QByteArray &authenticationData,
                       const QByteArray &authenticationTag,
                       const QVariantMap &customParameters,
                       QByteArray *decrypted,
                       CryptoManager::VerificationStatus *verificationStatus)
{
    Q_UNUSED(iv);
    Q_UNUSED(blockMode);
    Q_UNUSED(padding);
    Q_UNUSED(authenticationData);
    Q_UNUSED(authenticationTag);
    Q_UNUSED(customParameters);

    if (!verificationStatus) {
        return Result(Result::CryptoPluginDecryptionError,
                      QStringLiteral("missing verificationStatus argument."));
    }
    *verificationStatus = CryptoManager::VerificationStatusUnknown;

    if (key.storagePluginName() != name()) {
        return Result(Result::CryptoPluginDecryptionError,
                      QStringLiteral("cannot decrypt with a non RNP key."));
    }

    QList<Rnp::Signature> signers;
    *decrypted = m_rnp->decrypt(data, &signers);
    if (decrypted->isEmpty()) {
        return Result(Result::CryptoPluginDecryptionError,
                      QStringLiteral("cannot decrypt data."));
    }
    for (const Rnp::Signature &sig : signers) {
        if (key.collectionName() == sig.keyid &&
            key.name() == sig.fingerprint) {
            if (sig.status == Rnp::Signature::VALID)
                *verificationStatus = CryptoManager::VerificationSucceeded;
            else if (sig.status == Rnp::Signature::EXPIRED)
                *verificationStatus = CryptoManager::VerificationKeyExpired;
            else if (sig.status == Rnp::Signature::KEY_NOT_FOUND)
                *verificationStatus = CryptoManager::VerificationKeyInvalid;
            else if (sig.status == Rnp::Signature::INVALID)
                *verificationStatus = CryptoManager::VerificationFailed;
            return Result();
        }
    }
    return Result();
}

Result RnpFfi::initializeCipherSession(quint64 clientId,
                                       const QByteArray &iv,
                                       const Key &key, // or keyreference, i.e. Key(keyName)
                                       CryptoManager::Operation operation,
                                       CryptoManager::BlockMode blockMode,
                                       CryptoManager::EncryptionPadding encryptionPadding,
                                       CryptoManager::SignaturePadding signaturePadding,
                                       CryptoManager::DigestFunction digestFunction,
                                       const QVariantMap &customParameters,
                                       quint32 *cipherSessionToken)
{
    Q_UNUSED(clientId);
    Q_UNUSED(iv);
    Q_UNUSED(key);
    Q_UNUSED(operation);
    Q_UNUSED(blockMode);
    Q_UNUSED(encryptionPadding);
    Q_UNUSED(signaturePadding);
    Q_UNUSED(digestFunction);
    Q_UNUSED(customParameters);
    Q_UNUSED(cipherSessionToken);
    return Result(Result::OperationNotSupportedError,
                  QStringLiteral("The RNP plugin doesn't support cipher."));
}

Result RnpFfi::updateCipherSessionAuthentication(quint64 clientId,
                                                 const QByteArray &authenticationData,
                                                 const QVariantMap &customParameters,
                                                 quint32 cipherSessionToken)
{
    Q_UNUSED(clientId);
    Q_UNUSED(authenticationData);
    Q_UNUSED(customParameters);
    Q_UNUSED(cipherSessionToken);
    return Result(Result::OperationNotSupportedError,
                  QStringLiteral("The RNP plugin doesn't support cipher."));
}

Result RnpFfi::updateCipherSession(quint64 clientId,
                                   const QByteArray &data,
                                   const QVariantMap &customParameters,
                                   quint32 cipherSessionToken,
                                   QByteArray *generatedData)
{
    Q_UNUSED(clientId);
    Q_UNUSED(data);
    Q_UNUSED(cipherSessionToken);
    Q_UNUSED(customParameters);
    Q_UNUSED(generatedData);
    return Result(Result::OperationNotSupportedError,
                  QStringLiteral("The RNP plugin doesn't support cipher."));
}

Result RnpFfi::finalizeCipherSession(quint64 clientId,
                                     const QByteArray &data,
                                     const QVariantMap &customParameters,
                                     quint32 cipherSessionToken,
                                     QByteArray *generatedData,
                                     CryptoManager::VerificationStatus *verificationStatus)
{
    Q_UNUSED(clientId);
    Q_UNUSED(data);
    Q_UNUSED(cipherSessionToken);
    Q_UNUSED(customParameters);
    Q_UNUSED(generatedData);
    Q_UNUSED(verificationStatus);
    return Result(Result::OperationNotSupportedError,
                  QStringLiteral("The RNP plugin doesn't support cipher."));
}
