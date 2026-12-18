/*
 * Copyright (C) 2026 Damien Caliste.
 * Contact: Damien Caliste <dcaliste@free.fr>
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#include "rnp_p.h"

#include <rnp/rnp_err.h>

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>

#include <utility>

#include <Crypto/Plugins/extensionplugins.h>
#include <Secrets/secretmanager.h>
#include <Secrets/interactionrequest.h>
#include <Secrets/storedsecretrequest.h>
#include <Secrets/storesecretrequest.h>
#include <Secrets/deletesecretrequest.h>
#include <Secrets/createcollectionrequest.h>

#include <MDConfItem>

Q_LOGGING_CATEGORY(lcRnp, "org.sailfish.crypto.rnp", QtWarningMsg)

// The Secrets collection keeping the passphrases of keys. Secrets
// counts the email application as the platform, which owns it: once
// unlocked, every privileged application can read it.
static const QString PassphraseCollection = QStringLiteral("RNP");

// Fingerprint of the primary key, so that a key and its subkeys
// share one cached passphrase.
static QString primaryFingerprint(rnp_key_handle_t key)
{
    QString fp;
    char *fprint = nullptr;
    if (rnp_key_get_primary_fprint(key, &fprint) != RNP_SUCCESS || !fprint)
        rnp_key_get_fprint(key, &fprint);
    if (fprint) {
        fp = QString::fromLatin1(fprint);
        rnp_buffer_destroy(fprint);
    }
    return fp;
}

static bool ensureCacheCollection(Sailfish::Secrets::SecretManager *manager,
                                  const QString &collectionName)
{
    Sailfish::Secrets::CreateCollectionRequest request;
    request.setManager(manager);
    request.setCollectionName(collectionName);
    request.setAccessControlMode(Sailfish::Secrets::SecretManager::OwnerOnlyMode);
    request.setCollectionLockType(Sailfish::Secrets::CreateCollectionRequest::DeviceLock);
    request.setDeviceLockUnlockSemantic(Sailfish::Secrets::SecretManager::DeviceLockKeepUnlocked);
    request.setStoragePluginName(Sailfish::Secrets::SecretManager::DefaultEncryptedStoragePluginName);
    request.setEncryptionPluginName(Sailfish::Secrets::SecretManager::DefaultEncryptedStoragePluginName);
    request.startRequest();
    request.waitForFinished();
    if (request.result().code() == Sailfish::Secrets::Result::Failed
        && request.result().errorCode() != Sailfish::Secrets::Result::CollectionAlreadyExistsError) {
        qCWarning(lcRnp) << "cannot create the passphrase collection:" << request.result().errorMessage();
        return false;
    }
    return true;
}

static bool copyPassphrase(QByteArray *passphrase, char buf[], size_t buf_len)
{
    const bool fits = size_t(passphrase->length()) < buf_len;
    if (fits)
        memcpy(buf, passphrase->constData(), passphrase->length() + 1);
    else
        qCWarning(lcRnp) << "passphrase too long";
    passphrase->fill('\0');
    return fits;
}

static bool unlock(rnp_ffi_t        ffi,
                   void *           app_ctx,
                   rnp_key_handle_t key,
                   const char *     pgp_context,
                   char             buf[],
                   size_t           buf_len)
{
    Q_UNUSED(ffi);
    const Rnp *rnp = static_cast<const Rnp*>(app_ctx);

    QString fp;
    char *fprint = nullptr;
    if (rnp_key_get_fprint(key, &fprint) == RNP_SUCCESS) {
        fp = QString::fromLatin1(fprint);
        rnp_buffer_destroy(fprint);
    }
    qCDebug(lcRnp) << "needing a password for key" << fp << " within context" << pgp_context;

    Sailfish::Secrets::SecretManager secretManager;

    // Only passphrases of keys used to sign or decrypt are cached:
    // librnp also asks for symmetric passwords and new passphrases.
    bool useCache = key && rnp && rnp->passphraseCache()
        && (!strcmp(pgp_context, "sign") || !strcmp(pgp_context, "decrypt"))
        && MDConfItem(QStringLiteral("/desktop/sailfish/secrets/storeGnuPGPassphrases"))
               .value(QVariant(true)).toBool();
    Sailfish::Secrets::Secret::Identifier cacheId;
    if (useCache) {
        cacheId = Sailfish::Secrets::Secret::Identifier(
            primaryFingerprint(key), PassphraseCollection,
            Sailfish::Secrets::SecretManager::DefaultEncryptedStoragePluginName);
        useCache = cacheId.isValid();
    }
    if (useCache) {
        Sailfish::Secrets::StoredSecretRequest request;
        request.setManager(&secretManager);
        request.setUserInteractionMode(Sailfish::Secrets::SecretManager::SystemInteraction);
        request.setIdentifier(cacheId);
        request.startRequest();
        request.waitForFinished();
        if (request.result().code() == Sailfish::Secrets::Result::Succeeded) {
            QByteArray passphrase = request.secret().data();
            if (Rnp::checkPassphrase(key, passphrase)) {
                qCDebug(lcRnp) << "using the cached passphrase";
                return copyPassphrase(&passphrase, buf, buf_len);
            }
            passphrase.fill('\0');
            qCDebug(lcRnp) << "removing a cached passphrase that does not unlock the key";
            Sailfish::Secrets::DeleteSecretRequest remove;
            remove.setManager(&secretManager);
            remove.setUserInteractionMode(Sailfish::Secrets::SecretManager::SystemInteraction);
            remove.setIdentifier(cacheId);
            remove.startRequest();
            remove.waitForFinished();
            if (remove.result().code() != Sailfish::Secrets::Result::Succeeded)
                qCWarning(lcRnp) << "cannot remove the cached passphrase:" << remove.result().errorMessage();
        } else if (request.result().errorCode() == Sailfish::Secrets::Result::DaemonError) {
            // Secrets did not answer: a prompt would go through
            // Secrets as well.
            qCWarning(lcRnp) << "no reply from the passphrase cache:" << request.result().errorMessage();
            return false;
        } else if (request.result().errorCode() != Sailfish::Secrets::Result::InvalidCollectionError
                   && request.result().errorCode() != Sailfish::Secrets::Result::InvalidSecretError) {
            // Store only when the cache answered that it has no
            // passphrase yet, not when access was refused.
            qCDebug(lcRnp) << "passphrase cache unavailable:" << request.result().errorMessage();
            useCache = false;
        }
    }

    Sailfish::Secrets::InteractionParameters::PromptText prompt;
    if (!strcmp(pgp_context, "sign"))
        prompt.setInstruction(QStringLiteral("Unlock key %1 to sign").arg(fp.right(8)));
    else if (!strcmp(pgp_context, "decrypt"))
        prompt.setInstruction(QStringLiteral("Unlock key %1 to decrypt").arg(fp.right(8)));

    Sailfish::Secrets::InteractionParameters uiParams;
    uiParams.setPromptText(prompt);
    uiParams.setInputType(Sailfish::Secrets::InteractionParameters::AlphaNumericInput);
    uiParams.setEchoMode(Sailfish::Secrets::InteractionParameters::PasswordEcho);

    Sailfish::Secrets::InteractionRequest request;
    request.setInteractionParameters(uiParams);
    request.setManager(&secretManager);

    qCDebug(lcRnp) << "Starting passphrase request";
    request.startRequest();
    request.waitForFinished();
    if (request.result().code() != Sailfish::Secrets::Result::Succeeded)
        return false;

    QByteArray passphrase = request.userInput();
    if (useCache && size_t(passphrase.length()) < buf_len
        && Rnp::checkPassphrase(key, passphrase)
        && ensureCacheCollection(&secretManager, cacheId.collectionName())) {
        Sailfish::Secrets::StoreSecretRequest store;
        store.setManager(&secretManager);
        store.setSecretStorageType(Sailfish::Secrets::StoreSecretRequest::CollectionSecret);
        store.setUserInteractionMode(Sailfish::Secrets::SecretManager::SystemInteraction);
        Sailfish::Secrets::Secret secret(cacheId);
        secret.setType(Sailfish::Secrets::Secret::TypeBlob);
        secret.setData(passphrase);
        store.setSecret(secret);
        qCDebug(lcRnp) << "storing the passphrase";
        store.startRequest();
        store.waitForFinished();
        if (store.result().code() != Sailfish::Secrets::Result::Succeeded)
            qCWarning(lcRnp) << "cannot store the passphrase:" << store.result().errorMessage();
    }
    return copyPassphrase(&passphrase, buf, buf_len);
}

bool Rnp::checkPassphrase(rnp_key_handle_t key, const QByteArray &passphrase)
{
    if (rnp_key_unlock(key, passphrase.constData()) != RNP_SUCCESS)
        return false;
    rnp_key_lock(key);
    return true;
}

Rnp::Rnp(Rnp::Format format, bool passphraseCache)
    : m_format(format)
    , m_passphraseCache(passphraseCache)
{
    if (format == Rnp::GPG_COMPAT) {
        rnp_ffi_create(&m_ffi, RNP_KEYSTORE_GPG, RNP_KEYSTORE_GPG);
        m_keyringPath = QDir::home().absoluteFilePath(".gnupg");
        m_publicKeyPath = QDir::home().absoluteFilePath(".gnupg/pubring.gpg");
        m_secretKeyPath = QDir::home().absoluteFilePath(".gnupg/secring.gpg");
    } else {
        rnp_ffi_create(&m_ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX);
        m_keyringPath = QDir::home().absoluteFilePath(".rnp");
        m_publicKeyPath = QDir::home().absoluteFilePath(".rnp/pubring.kbx");
        m_secretKeyPath = QDir::home().absoluteFilePath(".rnp/secring.kbx");
    }
    rnp_ffi_set_pass_provider(m_ffi, unlock, this);
}

Rnp::~Rnp()
{
    delete m_publicKeyring;
    delete m_secretKeyring;
    rnp_ffi_destroy(m_ffi);
}

bool Rnp::passphraseCache() const
{
    return m_passphraseCache;
}

Rnp::Keyring& Rnp::publicKeyring() const
{
    if (!m_publicKeyring)
        m_publicKeyring = new Keyring(this, Keyring::PUBLIC);
    return *m_publicKeyring;
}

Rnp::Keyring& Rnp::secretKeyring() const
{
    if (!m_secretKeyring)
        m_secretKeyring = new Keyring(this, Keyring::SECRET);
    return *m_secretKeyring;
}

QStringList Rnp::importKeys(const QByteArray &data)
{
    if (!m_publicKeyring)
        m_publicKeyring = new Keyring(this, Keyring::PUBLIC);
    if (!m_secretKeyring)
        m_secretKeyring = new Keyring(this, Keyring::SECRET);

    QStringList ret;
    rnp_result_t res;
    rnp_input_t in = nullptr;
    char *json = nullptr;
    QJsonDocument keys;
    // As for the GnuPG plugin, data starting with file:// names the file to read.
    if (data.startsWith("file://")) {
        const QByteArray path = data.mid(7);
        res = rnp_input_from_path(&in, path.constData());
    } else {
        res = rnp_input_from_memory(&in, (const uint8_t*)data.data(), data.length(), false);
    }
    if (res) {
        qCWarning(lcRnp) << "cannot read key data." << res;
        goto out;
    }
    if ((res = rnp_import_keys(m_ffi, in, RNP_LOAD_SAVE_PUBLIC_KEYS
                               | RNP_LOAD_SAVE_SECRET_KEYS | RNP_LOAD_SAVE_PERMISSIVE,
                               &json))) {
        qCWarning(lcRnp) << "cannot import keys from data." << res;
        goto out;
    }
    keys = QJsonDocument::fromJson(json);
    for (const QJsonValue &key : keys.object()["keys"].toArray()) {
        
        qCDebug(lcRnp) << "import" << key.toObject()["fingerprint"];
        ret << key.toObject()["fingerprint"].toString();
    }
    // The daemon does not destroy its plugins, so the keyrings are saved now.
    if (!ret.isEmpty() && (!m_publicKeyring->save() || !m_secretKeyring->save()))
        ret.clear();
 out:
    if (in)
        rnp_input_destroy(in);
    if (json)
        rnp_buffer_destroy(json);
    return ret;    
}

QByteArray Rnp::sign(const QByteArray &data, const Rnp::Key key[], bool armor) const
{
    QByteArray ret;
    rnp_input_t in = nullptr;
    rnp_output_t out = nullptr;
    rnp_op_sign_t op = nullptr;
    rnp_result_t res;

    qCDebug(lcRnp) << "calling sign().";
    if ((res = rnp_input_from_memory(&in, (const uint8_t*)data.data(), data.length(), false))) {
        qCWarning(lcRnp) << "cannot create memory buffer from data." << res;
        goto out;
    }
    if ((res = rnp_output_to_memory(&out, 1024 * 1024))) {
        qCWarning(lcRnp) << "cannot create memory buffer for output." << res;
        goto out;
    }
    if ((res = rnp_op_sign_detached_create(&op, m_ffi, in, out))) {
        qCWarning(lcRnp) << "cannot create a sign operation." << res;
        goto out;
    }
    if ((res = rnp_op_sign_set_armor(op, armor))) {
        qCWarning(lcRnp) << "cannot set armor status." << res;
        goto out;
    }
    for (uint i = 0; key[i].isValid(); i++) {
        qCDebug(lcRnp) << "adding a key.";
        bool canSign;
        if ((res = rnp_key_allows_usage(key[i], "sign", &canSign)) || !canSign ) {
            qCWarning(lcRnp) << "key cannot sign." << res;
            goto out;
        }
        if ((res = rnp_op_sign_add_signature(op, key[i], nullptr))) {
            qCWarning(lcRnp) << "cannot add key for signature." << res;
            goto out;
        }
    }
    qCDebug(lcRnp) << "Starting signing operation.";
    uint8_t *buf;
    size_t len;
    if ((res = rnp_op_sign_execute(op))
        || (res = rnp_output_memory_get_buf(out, &buf, &len, false))) {
        qCWarning(lcRnp) << "cannot sign or retrieve output." << res;
        goto out;
    } else {
        ret = QByteArray((char*)buf, len);
    }
 out:
    if (in)
        rnp_input_destroy(in);
    if (out)
        rnp_output_destroy(out);
    if (op)
        rnp_op_sign_destroy(op);
    return ret;
}

static Rnp::Signature toSignature(rnp_ffi_t ffi, rnp_op_verify_signature_t vsig)
{
    rnp_result_t res;
    rnp_key_handle_t key = nullptr;
    if ((res = rnp_op_verify_signature_get_key(vsig, &key))) {
        if (res == RNP_ERROR_KEY_NOT_FOUND) {
            QString id, fp;
            rnp_signature_handle_t sig = nullptr;
            if (rnp_op_verify_signature_get_handle(vsig, &sig) == RNP_SUCCESS) {
                char *keyid = nullptr;
                if (rnp_signature_get_keyid(sig, &keyid) == RNP_SUCCESS) {
                    id = QString::fromLatin1(keyid);
                    rnp_buffer_destroy(keyid);
                }
                char *fprint = nullptr;
                if (rnp_signature_get_key_fprint(sig, &fprint) == RNP_SUCCESS) {
                    fp = QString::fromLatin1(fprint);
                    rnp_buffer_destroy(fprint);
                }
                rnp_signature_handle_destroy(sig);
            }
            qCDebug(lcRnp) << "key not found for signature" << id << fp;
            return Rnp::Signature(Rnp::Signature::KEY_NOT_FOUND, id, fp);
        } else {
            qCWarning(lcRnp) << "error retrieving key used for signature";
            return Rnp::Signature();
        }
    }

    QString fp;
    char *fprint = nullptr;
    if (rnp_key_get_fprint(key, &fprint) == RNP_SUCCESS) {
        fp = QString::fromLatin1(fprint);
        rnp_buffer_destroy(fprint);
    }
    QString id;
    bool primary = false;
    if (rnp_key_is_primary(key, &primary) == RNP_SUCCESS && primary) {
        char *keyid = nullptr;
        if (rnp_key_get_keyid(key, &keyid) == RNP_SUCCESS) {
            id = QString::fromLatin1(keyid);
            rnp_buffer_destroy(keyid);
        }
    } else {
        fprint = nullptr;
        rnp_key_handle_t pkey = nullptr;
        if (rnp_key_get_primary_fprint(key, &fprint) == RNP_SUCCESS
            && rnp_locate_key(ffi, "fingerprint", fprint, &pkey) == RNP_SUCCESS) {
            char *keyid = nullptr;
            if (rnp_key_get_keyid(pkey, &keyid) == RNP_SUCCESS) {
                id = QString::fromLatin1(keyid);
                rnp_buffer_destroy(keyid);
            }
        }
        if (fprint)
            rnp_buffer_destroy(fprint);
        if (pkey)
            rnp_key_handle_destroy(pkey);
    }
    QString fpp;
    if (rnp_key_get_primary_fprint(key, &fprint) == RNP_SUCCESS) {
        fp = QString::fromLatin1(fprint);
        rnp_buffer_destroy(fprint);
    }
    rnp_key_handle_destroy(key);

    qCDebug(lcRnp) << "found a signature" << fp << rnp_op_verify_signature_get_status(vsig);

    switch (rnp_op_verify_signature_get_status(vsig)) {
    case RNP_SUCCESS:
        return Rnp::Signature{Rnp::Signature::VALID, id, fp};
    case RNP_ERROR_SIGNATURE_EXPIRED:
        return Rnp::Signature{Rnp::Signature::EXPIRED, id, fp};
    case RNP_ERROR_KEY_NOT_FOUND:
        return Rnp::Signature{Rnp::Signature::KEY_NOT_FOUND, id, fp};
    case RNP_ERROR_SIGNATURE_INVALID:
        return Rnp::Signature{Rnp::Signature::INVALID, id, fp};
    default:
        return Rnp::Signature{Rnp::Signature::UNKNOWN, id, fp};
    }
}

QList<Rnp::Signature> Rnp::verify(const QByteArray &data, const QByteArray &signature) const
{
    QList<Signature> ret;
    rnp_input_t in = nullptr;
    rnp_input_t sig = nullptr;
    rnp_op_verify_t op = nullptr;
    rnp_result_t res;

    qCDebug(lcRnp) << "calling verify().";
    if ((res = rnp_input_from_memory(&in, (const uint8_t*)data.data(), data.length(), false))) {
        qCWarning(lcRnp) << "cannot create memory buffer from data." << res;
        goto out;
    }
    if ((res = rnp_input_from_memory(&sig, (const uint8_t*)signature.data(), signature.length(), false))) {
        qCWarning(lcRnp) << "cannot create memory buffer from signature." << res;
        goto out;
    }
    if (!m_publicKeyring)
        m_publicKeyring = new Keyring(this, Keyring::PUBLIC);
    if ((res = rnp_op_verify_detached_create(&op, m_ffi, in, sig))) {
        qCWarning(lcRnp) << "cannot create a verify operation." << res;
        goto out;
    }
    qCDebug(lcRnp) << "Starting verification operation.";
    if ((res = rnp_op_verify_execute(op))) {
        qCWarning(lcRnp) << "cannot verify." << res;
    }
    size_t len;
    if (rnp_op_verify_get_signature_count(op, &len) == RNP_SUCCESS) {
        qCDebug(lcRnp) << "sign from" << len << "keys";
        for (size_t i = 0; i < len; i++) {
            rnp_op_verify_signature_t vsig = nullptr;
            if (rnp_op_verify_get_signature_at(op, i, &vsig) == RNP_SUCCESS) {
                ret.append(toSignature(m_ffi, vsig));
            }
        }
    }
 out:
    if (in)
        rnp_input_destroy(in);
    if (sig)
        rnp_input_destroy(sig);
    if (op)
        rnp_op_verify_destroy(op);
    return ret;
}

QByteArray Rnp::encrypt(const QByteArray &data, const Rnp::Key recipients[],
                        const Rnp::Key signers[], bool armor) const
{
    QByteArray ret;
    rnp_input_t in = nullptr;
    rnp_output_t out = nullptr;
    rnp_op_encrypt_t op = nullptr;
    rnp_result_t res;

    qCDebug(lcRnp) << "calling encrypt().";
    if ((res = rnp_input_from_memory(&in, (const uint8_t*)data.data(), data.length(), false))) {
        qCWarning(lcRnp) << "cannot create memory buffer from data." << res;
        goto out;
    }
    if ((res = rnp_output_to_memory(&out, 1024 * 1024 * 1024))) {
        qCWarning(lcRnp) << "cannot create memory buffer for output." << res;
        goto out;
    }
    if ((res = rnp_op_encrypt_create(&op, m_ffi, in, out))) {
        qCWarning(lcRnp) << "cannot create a sign operation." << res;
        goto out;
    }
    if ((res = rnp_op_encrypt_set_armor(op, armor))) {
        qCWarning(lcRnp) << "cannot set armor status." << res;
        goto out;
    }
    for (uint i = 0; recipients[i].isValid(); i++) {
        qCDebug(lcRnp) << "adding a key.";
        bool canEncrypt;
        if ((res = rnp_key_allows_usage(recipients[i], "encrypt", &canEncrypt)) || !canEncrypt ) {
            qCWarning(lcRnp) << "key cannot encrypt." << res;
            goto out;
        }
        if ((res = rnp_op_encrypt_add_recipient(op, recipients[i]))) {
            qCWarning(lcRnp) << "cannot add recipient key." << res;
            goto out;
        }
    }
    for (uint i = 0; signers[i].isValid(); i++) {
        qCDebug(lcRnp) << "adding a key.";
        bool canSign;
        if ((res = rnp_key_allows_usage(signers[i], "sign", &canSign)) || !canSign ) {
            qCWarning(lcRnp) << "key cannot sign." << res;
            goto out;
        }
        if ((res = rnp_op_encrypt_add_signature(op, signers[i], nullptr))) {
            qCWarning(lcRnp) << "cannot add signature key." << res;
            goto out;
        }
    }
    qCDebug(lcRnp) << "Starting encrypting operation.";
    uint8_t *buf;
    size_t len;
    if ((res = rnp_op_encrypt_execute(op))
        || (res = rnp_output_memory_get_buf(out, &buf, &len, false))) {
        qCWarning(lcRnp) << "cannot encrypt or retrieve output." << res;
        goto out;
    } else {
        ret = QByteArray((char*)buf, len);
    }
 out:
    if (in)
        rnp_input_destroy(in);
    if (out)
        rnp_output_destroy(out);
    if (op)
        rnp_op_encrypt_destroy(op);
    return ret;
}

QByteArray Rnp::decrypt(const QByteArray &data, QList<Rnp::Signature> *signers) const
{
    QByteArray ret;
    rnp_input_t in = nullptr;
    rnp_output_t out = nullptr;
    rnp_op_verify_t op = nullptr;
    rnp_recipient_handle_t user = nullptr;
    rnp_result_t res;

    qCDebug(lcRnp) << "calling decrypt().";
    if ((res = rnp_input_from_memory(&in, (const uint8_t*)data.data(), data.length(), false))) {
        qCWarning(lcRnp) << "cannot create memory buffer from data." << res;
        goto out;
    }
    if ((res = rnp_output_to_memory(&out, 1024 * 1024 * 1024))) {
        qCWarning(lcRnp) << "cannot create memory buffer for output." << res;
        goto out;
    }
    if (!m_publicKeyring)
        m_publicKeyring = new Keyring(this, Keyring::PUBLIC);
    if (!m_secretKeyring)
        m_secretKeyring = new Keyring(this, Keyring::SECRET);
    qCDebug(lcRnp) << "Starting decrypting operation.";
    if ((res = rnp_op_verify_create(&op, m_ffi, in, out))) {
        qCWarning(lcRnp) << "cannot create a verify operation." << res;
        goto out;
    }
    if ((res = rnp_op_verify_set_flags(op, RNP_VERIFY_IGNORE_SIGS_ON_DECRYPT))) {
        qCWarning(lcRnp) << "cannot set verify flags." << res;
        goto out;
    }
    uint8_t *buf;
    size_t len;
    if ((res = rnp_op_verify_execute(op))
        || (res = rnp_output_memory_get_buf(out, &buf, &len, false))) {
        qCWarning(lcRnp) << "cannot decrypt or retrieve output." << res;
        goto out;
    }
    ret = QByteArray((char*)buf, len);
    if (signers) {
        if (rnp_op_verify_get_signature_count(op, &len) == RNP_SUCCESS) {
            for (size_t i = 0; i < len; i++) {
                rnp_op_verify_signature_t vsig = nullptr;
                if (rnp_op_verify_get_signature_at(op, i, &vsig) == RNP_SUCCESS) {
                    signers->append(toSignature(m_ffi, vsig));
                }
            }
        }
    }
    if (rnp_op_verify_get_used_recipient(op, &user) == RNP_SUCCESS) {
        char *keyid = nullptr;
        if (rnp_recipient_get_keyid(user, &keyid) == RNP_SUCCESS) {
            Key key(this, "keyid", QString::fromLatin1(keyid));
            rnp_buffer_destroy(keyid);
            qCDebug(lcRnp) << "used key for decryption" << key.fingerprint();
        }
    }
 out:
    if (in)
        rnp_input_destroy(in);
    if (out)
        rnp_output_destroy(out);
    if (op)
        rnp_op_verify_destroy(op);
    return ret;
}

Rnp::Key::Key()
{
}

Rnp::Key::Key(const Rnp *rnp, const char *key, const QString &value)
{
    qCDebug(lcRnp) << "loading key" << key << value;
    rnp_result_t res;
    if ((res = rnp_locate_key(rnp->m_ffi, key, value.toLatin1().data(), &m_key)) != RNP_SUCCESS) {
        qCWarning(lcRnp) << "key not available." << res;
    }
    bool primary = false;
    char *fp = nullptr;
    if (m_key && rnp_key_is_primary(m_key, &primary) == RNP_SUCCESS && primary) {
        m_primary = m_key;
    } else if (m_key && rnp_key_get_primary_fprint(m_key, &fp) == RNP_SUCCESS) {
        rnp_locate_key(rnp->m_ffi, "fingerprint", fp, &m_primary);
        rnp_buffer_destroy(fp);
    }
}

Rnp::Key::Key(Rnp::Key &&other)
{
    m_key = other.m_key;
    m_primary = other.m_primary;
    other.m_key = nullptr;
    other.m_primary = nullptr;
}

Rnp::Key& Rnp::Key::operator=(Rnp::Key &&other)
{
    // other releases the handles this key held.
    std::swap(m_key, other.m_key);
    std::swap(m_primary, other.m_primary);
    return *this;
}

Rnp::Key::~Key()
{
    if (m_primary && m_primary != m_key)
        rnp_key_handle_destroy(m_primary);
    if (m_key)
        rnp_key_handle_destroy(m_key);
}

bool Rnp::Key::isValid() const
{
    return m_key != nullptr;
}

bool Rnp::Key::hasSecret() const
{
    bool secret = false;
    return m_key && rnp_key_have_secret(m_key, &secret) == RNP_SUCCESS && secret;
}

QString Rnp::Key::keyid() const
{
    QString id;
    char *keyid = NULL;
    if (m_primary && rnp_key_get_keyid(m_primary, &keyid) == RNP_SUCCESS) {
        id = QString::fromLatin1(keyid);
        rnp_buffer_destroy(keyid);
    }
    return id;
}

QString Rnp::Key::fingerprint() const
{
    QString fp;
    char *fprint = nullptr;
    if (m_key && rnp_key_get_fprint(m_key, &fprint) == RNP_SUCCESS) {
        fp = QString::fromLatin1(fprint);
        rnp_buffer_destroy(fprint);
    }
    return fp;
}

QStringList Rnp::Key::fingerprints() const
{
    qCDebug(lcRnp) << "listing sub keys";
    QStringList fps;
    fps << fingerprint();

    size_t n = 0;
    if (m_key && m_key == m_primary
        && rnp_key_get_subkey_count(m_primary, &n) == RNP_SUCCESS) {
        qCDebug(lcRnp) << "found" << n << "subkey";
        for (size_t i = 0; i < n; i++) {
            rnp_key_handle_t sub = nullptr;
            char *fprint = nullptr;
            if (rnp_key_get_subkey_at(m_primary, i, &sub) == RNP_SUCCESS
                && rnp_key_get_fprint(sub, &fprint) == RNP_SUCCESS) {
                fps << QString::fromLatin1(fprint);
            }
            if (fprint)
                rnp_buffer_destroy(fprint);
            if (sub)
                rnp_key_handle_destroy(sub);
        }
    }
    return fps;
}

bool Rnp::Key::remove()
{
    int flags = RNP_KEY_REMOVE_PUBLIC;
    bool secret = false;
    if (rnp_key_have_secret(m_key, &secret) == RNP_SUCCESS && secret) {
        flags |= RNP_KEY_REMOVE_SECRET;
    }
    bool primary = false;
    if (rnp_key_is_primary(m_key, &primary) == RNP_SUCCESS && primary) {
        flags |= RNP_KEY_REMOVE_SUBKEYS;
    }

    if (rnp_key_remove(m_key, flags) == RNP_SUCCESS) {
        if (m_primary == m_key)
            m_primary = nullptr;
        rnp_key_handle_destroy(m_key);
        m_key = nullptr;
    }

    return !isValid();
}

Sailfish::Crypto::Key Rnp::Key::toCryptoKey(const QString &pluginName) const
{
    Sailfish::Crypto::Key output;

    if (!isValid()) {
        return output;
    }

    output.setName(fingerprint());
    output.setCollectionName(keyid());
    output.setStoragePluginName(pluginName);
    output.setPublicKey(fingerprint().toLatin1());
    output.setPrivateKey("Rnp");

    QStringList emails;
    size_t n;
    if (rnp_key_get_uid_count(m_primary, &n) == RNP_SUCCESS) {
        for (size_t i = 0; i < n; i++) {
            rnp_uid_handle_t uid;
            if (rnp_key_get_uid_handle_at(m_primary, i, &uid) == RNP_SUCCESS) {
                uint32_t type;
                char *data = nullptr;
                if (rnp_uid_get_type(uid, &type) == RNP_SUCCESS
                    && type == RNP_USER_ID
                    && rnp_key_get_uid_at(m_primary, i, &data) == RNP_SUCCESS) {
                    // Keep the address of "Name <address>".
                    QString email = QString::fromUtf8(data);
                    const int start = email.lastIndexOf('<');
                    if (start >= 0 && email.endsWith('>'))
                        email = email.mid(start + 1, email.length() - start - 2);
                    if (!email.isEmpty())
                        emails << email;
                    rnp_buffer_destroy(data);
                }
                rnp_uid_handle_destroy(uid);
            }
        }
    }
    output.setFilterData("User-Emails", emails.join(","));
    bool expired = false;
    if (rnp_key_is_expired(m_key, &expired) == RNP_SUCCESS) {
        output.setFilterData("Expired", expired ? "true" : "false");
    }
    uint32_t creation;
    if (rnp_key_get_creation(m_key, &creation) == RNP_SUCCESS
        && creation) {
        output.setFilterData("Creation-Date",
                              QDateTime::fromMSecsSinceEpoch((qint64)creation * 1000).toString());
        // The expiration is a period from the creation, in seconds.
        uint32_t expiration = 0;
        if (rnp_key_get_expiration(m_key, &expiration) == RNP_SUCCESS && expiration) {
            const qint64 expiry = (qint64)creation + expiration;
            output.setFilterData("Expire-Date",
                                 QDateTime::fromMSecsSinceEpoch(expiry * 1000).toString());
        }
    }
    output.setOrigin(Sailfish::Crypto::Key::OriginUnknown);
    if (rnp_key_get_subkey_count(m_primary, &n) == RNP_SUCCESS) {
        output.setSize(n);
    }
    char *algo = nullptr;
    if (rnp_key_get_alg(m_key, &algo) == RNP_SUCCESS) {
        if (!strcmp(algo, "RSA"))
            output.setAlgorithm(Sailfish::Crypto::CryptoManager::AlgorithmRsa);
        else if (!strcmp(algo, "DSA"))
            output.setAlgorithm(Sailfish::Crypto::CryptoManager::AlgorithmDsa);
        else if (!strcmp(algo, "EDDSA"))
            output.setAlgorithm(Sailfish::Crypto::CryptoManager::AlgorithmEdDsa);
        else if (!strcmp(algo, "ECDSA"))
            output.setAlgorithm(Sailfish::Crypto::CryptoManager::AlgorithmEcDsa);
        else if (!strcmp(algo, "ECDH"))
            output.setAlgorithm(Sailfish::Crypto::CryptoManager::AlgorithmEcDh);
        else
            output.setAlgorithm(Sailfish::Crypto::CryptoManager::AlgorithmUnknown);
        rnp_buffer_destroy(algo);
    }
    Sailfish::Crypto::CryptoManager::Operations op
        = Sailfish::Crypto::CryptoManager::OperationVerify
        | Sailfish::Crypto::CryptoManager::OperationDecrypt;
    bool allow;
    if (rnp_key_allows_usage(m_key, "encrypt", &allow) == RNP_SUCCESS
        && allow) {
        op |= Sailfish::Crypto::CryptoManager::OperationEncrypt;
    }
    if (rnp_key_allows_usage(m_key, "sign", &allow) == RNP_SUCCESS
        && allow) {
        op |= Sailfish::Crypto::CryptoManager::OperationSign;
    }
    output.setOperations(op);

    return output;
}

Rnp::Keyring::Keyring(const Rnp *rnp, Rnp::Keyring::Level level)
    : m_level(level)
    , m_rnp(rnp)
{
    qCDebug(lcRnp) << "New key ring" << rnp->m_format << level;

    const char *format = RNP_KEYSTORE_KBX;
    if (rnp->m_format == GPG_COMPAT) {
        format = RNP_KEYSTORE_GPG;
    }

    // A missing keyring file is an empty keyring.
    if (!QFile::exists(level == PUBLIC ? rnp->m_publicKeyPath : rnp->m_secretKeyPath)) {
        m_valid = true;
        return;
    }

    rnp_input_t keyin = nullptr;
    if ((level == PUBLIC
         && rnp_input_from_path(&keyin, rnp->m_publicKeyPath.toUtf8().data()))
        || (level == SECRET
            && rnp_input_from_path(&keyin, rnp->m_secretKeyPath.toUtf8().data()))) {
        qCWarning(lcRnp) << "cannot set keyring path as inputs.";
        return;
    }

    qCDebug(lcRnp) << "loading key ring" << format << rnp->m_publicKeyPath;
    uint32_t flags = level == PUBLIC ? RNP_LOAD_SAVE_PUBLIC_KEYS : RNP_LOAD_SAVE_SECRET_KEYS;
    rnp_result_t res = rnp_load_keys(rnp->m_ffi, format, keyin, flags);
    rnp_input_destroy(keyin);
    
    m_valid = (res == RNP_SUCCESS);
    if (!m_valid)
        qCWarning(lcRnp) << "cannot load keyring, error code:" << res;
}

static bool appendTo(void *app_ctx, const void *buf, size_t len)
{
    ((QByteArray*)app_ctx)->append((const char*)buf, len);
    return true;
}

Rnp::Keyring::~Keyring()
{
    if (m_modified) {
        save();
    }
    if (m_valid) {
        uint32_t flags = m_level == PUBLIC ? RNP_KEY_UNLOAD_PUBLIC : RNP_KEY_UNLOAD_SECRET;
        rnp_unload_keys(m_rnp->m_ffi, flags);
    }
}

bool Rnp::Keyring::save()
{
    const char *format = RNP_KEYSTORE_KBX;
    if (m_rnp->m_format == GPG_COMPAT) {
        format = RNP_KEYSTORE_GPG;
    }

    uint32_t flags = m_level == PUBLIC ? RNP_LOAD_SAVE_PUBLIC_KEYS : RNP_LOAD_SAVE_SECRET_KEYS;
    QByteArray data;
    rnp_output_t keyout = nullptr;
    bool saved = false;
    if (rnp_output_to_callback(&keyout, appendTo, nullptr, &data) == RNP_SUCCESS) {
        const rnp_result_t res = rnp_save_keys(m_rnp->m_ffi, format, keyout, flags);
        rnp_output_destroy(keyout);
        // librnp takes a short write to a file for success, so the file
        // is written here; on failure it stays as it was. commit() in
        // Qt 5.6 does not see a failed flush, so flush() is checked.
        // A new file is private, as librnp creates it.
        const QString path = m_level == PUBLIC
            ? m_rnp->m_publicKeyPath : m_rnp->m_secretKeyPath;
        const bool exists = QFile::exists(path);
        // A missing directory is created owner-only, as the file is.
        const QString home = QFileInfo(path).absolutePath();
        const bool created = !QDir(home).exists();
        QSaveFile file(path);
        if (res != RNP_SUCCESS
            || (created && (!QDir().mkdir(home)
                            || !QFile::setPermissions(home, QFileDevice::ReadOwner
                                                      | QFileDevice::WriteOwner
                                                      | QFileDevice::ExeOwner)))
            || !file.open(QIODevice::WriteOnly)
            || (!exists && !file.setPermissions(QFileDevice::ReadOwner
                                                | QFileDevice::WriteOwner))
            || file.write(data) != data.size()
            || !file.flush()
            || !file.commit()) {
            qCWarning(lcRnp) << "cannot save keyring" << file.fileName() << res
                             << file.errorString();
        } else {
            saved = true;
        }
    }
    if (saved)
        m_modified = false;

    return saved;
}

bool Rnp::Keyring::isValid() const
{
    return m_valid;
}

QString Rnp::Keyring::path() const
{
    return m_rnp->m_keyringPath;
}

QStringList Rnp::Keyring::keyids() const
{
    QStringList lst;
    rnp_identifier_iterator_t it = NULL;
    if (rnp_identifier_iterator_create(m_rnp->m_ffi, &it, "fingerprint")) {
        qCWarning(lcRnp) << "cannot create iterator on key ring";
        return lst;
    }
    const char *fp = nullptr;
    while (rnp_identifier_iterator_next(it, &fp) == RNP_SUCCESS && fp) {
        rnp_key_handle_t key = nullptr;
        char *id = nullptr;
        bool primary = false;
        qCDebug(lcRnp) << "found one key" << fp;
        if (rnp_locate_key(m_rnp->m_ffi, "fingerprint", fp, &key) == RNP_SUCCESS
            && rnp_key_is_primary(key, &primary) == RNP_SUCCESS && primary
            && rnp_key_get_keyid(key, &id) == RNP_SUCCESS) {
            lst.append(QString::fromLatin1(id));
        }
        if (id)
            rnp_buffer_destroy(id);
        if (key)
            rnp_key_handle_destroy(key);
    }
    rnp_identifier_iterator_destroy(it);

    return lst;
}

Rnp::Key Rnp::Keyring::key(const QString &keyid)
{
    return Key(m_rnp, "keyid", keyid);
}

Rnp::Key Rnp::Keyring::key(const Sailfish::Crypto::Key &key)
{
    Key k(m_rnp, "keyid", key.collectionName().toUpper());
    if (k.fingerprint() == key.name().toUpper())
        return k;
    else if (k.fingerprints().contains(key.name().toUpper()))
        return fromFingerprint(key.name().toUpper());
    else
        return Key();
}

Rnp::Key Rnp::Keyring::fromFingerprint(const QString &fp)
{
    return Key(m_rnp, "fingerprint", fp);
}

bool Rnp::Keyring::remove(Rnp::Key &key)
{
    bool res = key.remove();
    m_modified = res || m_modified;

    return res;
}
