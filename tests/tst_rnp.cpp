/*
 * Copyright (C) 2026 Misja Hoebe.
 * All rights reserved.
 * BSD 3-Clause License, see LICENSE.
 */

#include <QtTest>
#include <QPluginLoader>
#include <QTemporaryDir>
#include <limits>

#include <signal.h>
#include <sys/resource.h>

#include <rnp/rnp.h>
#include <rnp/rnp_err.h>

#include "rnp_p.h"
#include "rnpffi.h"
#include "rnpkeys.h"

using namespace Sailfish;

// The plugin classes without the QObject of plugin.cpp, to get
// a new instance for each test.
class Plugin
    : public RnpFfi
    , public RnpKeys
{
public:
    Plugin()
        : RnpFfi(&m_rnp)
        , RnpKeys(&m_rnp)
        , m_rnp(Rnp::RNP_NATIVE)
    {
    }

    QString name() const override {
        return QStringLiteral("org.sailfishos.crypto.plugin.rnp.test");
    }

    QString displayName() const override {
        return QStringLiteral("RNP");
    }

    int version() const override {
        return 000001;
    }

    Rnp m_rnp;
};

static QByteArray algorithm(rnp_key_handle_t key)
{
    QByteArray name;
    char *alg = nullptr;
    if (rnp_key_get_alg(key, &alg) == RNP_SUCCESS) {
        name = alg;
        rnp_buffer_destroy(alg);
    }
    return name;
}

static QString fingerprint(rnp_key_handle_t key)
{
    QString fp;
    char *fprint = nullptr;
    if (rnp_key_get_fprint(key, &fprint) == RNP_SUCCESS) {
        fp = QString::fromLatin1(fprint);
        rnp_buffer_destroy(fprint);
    }
    return fp;
}

static QString keyid(rnp_key_handle_t key)
{
    QString id;
    char *value = nullptr;
    if (rnp_key_get_keyid(key, &value) == RNP_SUCCESS) {
        id = QString::fromLatin1(value);
        rnp_buffer_destroy(value);
    }
    return id;
}

static uint32_t version(rnp_key_handle_t key)
{
    uint32_t value = 0;
    rnp_key_get_version(key, &value);
    return value;
}

// A new Ed25519 key with an X25519 subkey, of version 4 or 6.
static rnp_key_handle_t newKey(rnp_ffi_t ffi, const char *userId, bool v6)
{
    rnp_key_handle_t primary = nullptr;
    rnp_op_generate_t op = nullptr;
    rnp_op_generate_t subOp = nullptr;
    const bool ok = rnp_op_generate_create(&op, ffi, RNP_ALGNAME_ED25519) == RNP_SUCCESS
        && (!v6 || rnp_op_generate_set_v6_key(op) == RNP_SUCCESS)
        && rnp_op_generate_set_userid(op, userId) == RNP_SUCCESS
        && rnp_op_generate_execute(op) == RNP_SUCCESS
        && rnp_op_generate_get_key(op, &primary) == RNP_SUCCESS
        && rnp_op_generate_subkey_create(&subOp, ffi, primary, RNP_ALGNAME_X25519) == RNP_SUCCESS
        && rnp_op_generate_execute(subOp) == RNP_SUCCESS;
    rnp_op_generate_destroy(subOp);
    rnp_op_generate_destroy(op);
    if (!ok) {
        rnp_key_handle_destroy(primary);
        primary = nullptr;
    }
    return primary;
}

class tst_Rnp : public QObject
{
    Q_OBJECT

private slots:
    void init();
    void cleanup();

    void loadPlugin();
    void missingKeyrings();
    void emptyKeyrings();
    void generatedKey();
    void gnupgHome();
    void subkeyReference();
    void removeKey();
    void removeOtherSubkey();
    void decryptSigned_data();
    void decryptSigned();
    void verifySubkeySignature();
    void encryptToImportedKey();
    void encryptWithoutEncryptionKey();
    void signWithSigningSubkey();
    void keyMetadata_data();
    void keyMetadata();
    void findSecrets_data();
    void findSecrets();
    void keyringSaved_data();
    void keyringSaved();
    void removalSaved_data();
    void removalSaved();
    void storedKey_data();
    void storedKey();
    void importAndStoreKey_data();
    void importAndStoreKey();
    void importFailure_data();
    void importFailure();
    void importCreatesHome();
    void capabilityFilters_data();
    void capabilityFilters();
    void keyAlgorithm_data();
    void keyAlgorithm();
    void generateAndStoreKey_data();
    void generateAndStoreKey();
    void expirationDate_data();
    void expirationDate();
    void generationRefused_data();
    void generationRefused();
    void generateSubkey_data();
    void generateSubkey();
    void subkeyRefused_data();
    void subkeyRefused();
    void subkeyOfProtectedKey_data();
    void subkeyOfProtectedKey();
    void versionsSideBySide();
    void generationNotSaved_data();
    void generationNotSaved();
    void notStoredRefused_data();
    void notStoredRefused();

private:
    QByteArray exportedKey(uint flags, QString *id, QStringList *fingerprints, bool v6 = false);
    bool saveKeyring(rnp_ffi_t ffi, const QString &fileName, const char *format, uint32_t flags);
    bool generateKey(QString *id, QStringList *fingerprints, const char *passphrase = nullptr,
                     bool v6 = false);
    QStringList savedFingerprints(const QString &fileName, uint32_t flags);

    QScopedPointer<QTemporaryDir> m_home;
};

// Each test has its own home: the plugin reads its keyrings from there.
void tst_Rnp::init()
{
    m_home.reset(new QTemporaryDir);
    QVERIFY(m_home->isValid());
    QVERIFY(QDir(m_home->path()).mkdir(QStringLiteral(".rnp")));
    qputenv("HOME", m_home->path().toLocal8Bit());
}

void tst_Rnp::cleanup()
{
    m_home.reset();
}

bool tst_Rnp::saveKeyring(rnp_ffi_t ffi, const QString &fileName, const char *format,
                          uint32_t flags)
{
    const QString path = m_home->path() + QLatin1Char('/') + fileName;
    rnp_output_t out = nullptr;
    if (rnp_output_to_path(&out, path.toLocal8Bit().constData()) != RNP_SUCCESS)
        return false;
    const rnp_result_t res = rnp_save_keys(ffi, format, out, flags);
    rnp_output_destroy(out);
    return res == RNP_SUCCESS;
}

// Writes keyrings with a new key to ~/.rnp: RSA, or Ed25519 of version 6.
// It is protected if a passphrase is given.
bool tst_Rnp::generateKey(QString *id, QStringList *fingerprints, const char *passphrase,
                          bool v6)
{
    rnp_ffi_t ffi = nullptr;
    if (rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX) != RNP_SUCCESS)
        return false;
    rnp_key_handle_t primary = nullptr;
    rnp_key_handle_t sub = nullptr;
    if (v6)
        primary = newKey(ffi, "Test <test@example.invalid>", true);
    else
        rnp_generate_key_rsa(ffi, 2048, 2048, "Test <test@example.invalid>", nullptr, &primary);
    bool ok = primary
        && rnp_key_get_subkey_at(primary, 0, &sub) == RNP_SUCCESS
        && (!passphrase
            || (rnp_key_protect(primary, passphrase, nullptr, nullptr, nullptr, 0) == RNP_SUCCESS
                && rnp_key_protect(sub, passphrase, nullptr, nullptr, nullptr, 0) == RNP_SUCCESS));
    if (ok) {
        *id = keyid(primary);
        *fingerprints = QStringList() << fingerprint(primary) << fingerprint(sub);
        ok = saveKeyring(ffi, QStringLiteral(".rnp/pubring.kbx"),
                         RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_PUBLIC_KEYS)
            && saveKeyring(ffi, QStringLiteral(".rnp/secring.kbx"),
                           RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_SECRET_KEYS);
    }
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(primary);
    rnp_ffi_destroy(ffi);
    return ok;
}

// A new key, exported from a keyring of its own.
QByteArray tst_Rnp::exportedKey(uint flags, QString *id, QStringList *fingerprints, bool v6)
{
    QByteArray data;
    rnp_ffi_t ffi = nullptr;
    if (rnp_ffi_create(&ffi, RNP_KEYSTORE_GPG, RNP_KEYSTORE_GPG) != RNP_SUCCESS)
        return data;
    rnp_key_handle_t primary = newKey(ffi, "Imported <imported@example.invalid>", v6);
    rnp_key_handle_t sub = nullptr;
    rnp_output_t out = nullptr;
    uint8_t *buf = nullptr;
    size_t len = 0;
    if (primary
        && rnp_key_get_subkey_at(primary, 0, &sub) == RNP_SUCCESS
        && rnp_output_to_memory(&out, 0) == RNP_SUCCESS
        && rnp_key_export(primary, out, flags | RNP_KEY_EXPORT_SUBKEYS) == RNP_SUCCESS
        && rnp_output_memory_get_buf(out, &buf, &len, false) == RNP_SUCCESS) {
        data = QByteArray((const char*)buf, len);
        *id = keyid(primary);
        *fingerprints = QStringList() << fingerprint(primary) << fingerprint(sub);
    }
    rnp_output_destroy(out);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(primary);
    rnp_ffi_destroy(ffi);
    return data;
}

// The fingerprints of the keys in a keyring file in ~/.rnp.
QStringList tst_Rnp::savedFingerprints(const QString &fileName, uint32_t flags)
{
    QStringList fps;
    rnp_ffi_t ffi = nullptr;
    rnp_input_t in = nullptr;
    rnp_identifier_iterator_t it = nullptr;
    const QString path = m_home->path() + QStringLiteral("/.rnp/") + fileName;
    if (rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX) == RNP_SUCCESS
        && rnp_input_from_path(&in, path.toLocal8Bit().constData()) == RNP_SUCCESS
        && rnp_load_keys(ffi, RNP_KEYSTORE_KBX, in, flags) == RNP_SUCCESS
        && rnp_identifier_iterator_create(ffi, &it, "fingerprint") == RNP_SUCCESS) {
        const char *fp = nullptr;
        while (rnp_identifier_iterator_next(it, &fp) == RNP_SUCCESS && fp)
            fps << QString::fromLatin1(fp);
    }
    rnp_identifier_iterator_destroy(it);
    rnp_input_destroy(in);
    rnp_ffi_destroy(ffi);
    return fps;
}

void tst_Rnp::loadPlugin()
{
    const QString path = QString::fromLocal8Bit(qgetenv("RNP_TEST_PLUGIN"));
    QVERIFY2(!path.isEmpty(), "RNP_TEST_PLUGIN is not set");

    QString id;
    QStringList fingerprints;
    QVERIFY(generateKey(&id, &fingerprints));

    QPluginLoader loader(path);
    QObject *plugin = loader.instance();
    QVERIFY2(plugin, qPrintable(loader.errorString()));

    Crypto::CryptoPlugin *crypto = qobject_cast<Crypto::CryptoPlugin*>(plugin);
    QVERIFY(crypto);
    QCOMPARE(crypto->name(), QStringLiteral("org.sailfishos.crypto.plugin.rnp.test"));

    Secrets::EncryptedStoragePlugin *storage
        = qobject_cast<Secrets::EncryptedStoragePlugin*>(plugin);
    QVERIFY(storage);
    QStringList names;
    QCOMPARE(storage->collectionNames(&names).code(), Secrets::Result::Succeeded);
    QCOMPARE(names, QStringList() << id << QStringLiteral("import"));
}

void tst_Rnp::missingKeyrings()
{
    QVERIFY(QDir(m_home->path()).rmdir(QStringLiteral(".rnp")));

    Plugin plugin;
    QStringList names;
    QCOMPARE(plugin.collectionNames(&names).code(), Secrets::Result::Succeeded);
    QCOMPARE(names, QStringList() << QStringLiteral("import"));
}

void tst_Rnp::emptyKeyrings()
{
    rnp_ffi_t ffi = nullptr;
    QCOMPARE(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX), rnp_result_t(RNP_SUCCESS));
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/pubring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_PUBLIC_KEYS));
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/secring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_ffi_destroy(ffi);

    Plugin plugin;
    QStringList names;
    QCOMPARE(plugin.collectionNames(&names).code(), Secrets::Result::Succeeded);
    QCOMPARE(names, QStringList() << QStringLiteral("import"));
}

void tst_Rnp::generatedKey()
{
    QString id;
    QStringList fingerprints;
    QVERIFY(generateKey(&id, &fingerprints));

    Plugin plugin;
    QStringList names;
    QCOMPARE(plugin.collectionNames(&names).code(), Secrets::Result::Succeeded);
    QCOMPARE(names, QStringList() << id << QStringLiteral("import"));

    QStringList secrets;
    QCOMPARE(plugin.secretNames(id, &secrets).code(), Secrets::Result::Succeeded);
    QCOMPARE(secrets, fingerprints);
}

// A keyring in ~/.gnupg is not read.
void tst_Rnp::gnupgHome()
{
    rnp_ffi_t ffi = nullptr;
    QCOMPARE(rnp_ffi_create(&ffi, RNP_KEYSTORE_GPG, RNP_KEYSTORE_GPG), rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_t primary = nullptr;
    QCOMPARE(rnp_generate_key_rsa(ffi, 2048, 2048, "Test <test@example.invalid>",
                                  nullptr, &primary),
             rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_destroy(primary);
    QVERIFY(QDir(m_home->path()).mkdir(QStringLiteral(".gnupg")));
    QVERIFY(saveKeyring(ffi, QStringLiteral(".gnupg/pubring.gpg"),
                        RNP_KEYSTORE_GPG, RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_ffi_destroy(ffi);

    Plugin plugin;
    QStringList names;
    QCOMPARE(plugin.collectionNames(&names).code(), Secrets::Result::Succeeded);
    QCOMPARE(names, QStringList() << QStringLiteral("import"));
}

void tst_Rnp::subkeyReference()
{
    QString id;
    QStringList fingerprints;
    QVERIFY(generateKey(&id, &fingerprints));

    Plugin plugin;
    const Crypto::Key reference(fingerprints.at(1), id, plugin.name());
    Rnp::Key key = plugin.m_rnp.publicKeyring().key(id);
    key = plugin.m_rnp.publicKeyring().key(reference);
    QCOMPARE(key.fingerprint(), fingerprints.at(1));
    QCOMPARE(key.keyid(), id);
}

void tst_Rnp::removeKey()
{
    QString id;
    QStringList fingerprints;
    QVERIFY(generateKey(&id, &fingerprints));

    Plugin plugin;
    QCOMPARE(plugin.removeSecret(id, fingerprints.at(1)).code(), Secrets::Result::Succeeded);
    QStringList secrets;
    QCOMPARE(plugin.secretNames(id, &secrets).code(), Secrets::Result::Succeeded);
    QCOMPARE(secrets, QStringList() << fingerprints.at(0));

    QCOMPARE(plugin.removeSecret(id, QString()).code(), Secrets::Result::Succeeded);
    QStringList names;
    QCOMPARE(plugin.collectionNames(&names).code(), Secrets::Result::Succeeded);
    QCOMPARE(names, QStringList() << QStringLiteral("import"));
}

// A subkey of another key is not found in a collection and not removed.
void tst_Rnp::removeOtherSubkey()
{
    QString id;
    QStringList fingerprints;
    QVERIFY(generateKey(&id, &fingerprints));
    QString otherId;
    QStringList other;
    const QByteArray data = exportedKey(RNP_KEY_EXPORT_PUBLIC, &otherId, &other);
    QVERIFY(!data.isEmpty());

    Plugin plugin;
    Crypto::Key key;
    QCOMPARE(plugin.importAndStoreKey(data, Crypto::Key(), QByteArray(), QVariantMap(),
                                      &key).code(),
             Crypto::Result::Succeeded);
    const Secrets::Result result = plugin.removeSecret(id, other.at(1));
    QCOMPARE(result.errorCode(), Secrets::Result::InvalidSecretError);
    QStringList secrets;
    QCOMPARE(plugin.secretNames(otherId, &secrets).code(), Secrets::Result::Succeeded);
    QCOMPARE(secrets, other);
}

void tst_Rnp::decryptSigned_data()
{
    QTest::addColumn<uint>("removal");
    QTest::addColumn<int>("status");

    QTest::newRow("signer with public key") << uint(RNP_KEY_REMOVE_SECRET)
                                            << int(Rnp::Signature::VALID);
    QTest::newRow("unknown signer")
        << uint(RNP_KEY_REMOVE_PUBLIC | RNP_KEY_REMOVE_SECRET)
        << int(Rnp::Signature::KEY_NOT_FOUND);
}

// A message to a stored key, signed by a key whose secret part, or
// all of it, is removed from the keyrings.
void tst_Rnp::decryptSigned()
{
    QFETCH(uint, removal);
    QFETCH(int, status);

    rnp_ffi_t ffi = nullptr;
    QCOMPARE(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX), rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_t recipient = nullptr;
    QCOMPARE(rnp_generate_key_rsa(ffi, 2048, 2048, "Recipient <recipient@example.invalid>",
                                  nullptr, &recipient),
             rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_t signer = nullptr;
    QCOMPARE(rnp_generate_key_rsa(ffi, 2048, 0, "Signer <signer@example.invalid>",
                                  nullptr, &signer),
             rnp_result_t(RNP_SUCCESS));

    const QByteArray plaintext("signed and encrypted");
    rnp_input_t in = nullptr;
    QCOMPARE(rnp_input_from_memory(&in, (const uint8_t*)plaintext.data(),
                                   plaintext.length(), false),
             rnp_result_t(RNP_SUCCESS));
    rnp_output_t out = nullptr;
    QCOMPARE(rnp_output_to_memory(&out, 0), rnp_result_t(RNP_SUCCESS));
    // Existing RSA keys must still decrypt; librnp does not encrypt to
    // them by default.
    QCOMPARE(rnp_add_security_rule(ffi, RNP_FEATURE_PK_ALG, RNP_ALGNAME_RSA,
                                   RNP_SECURITY_OVERRIDE, 0, RNP_SECURITY_DEFAULT),
             rnp_result_t(RNP_SUCCESS));
    rnp_op_encrypt_t op = nullptr;
    QCOMPARE(rnp_op_encrypt_create(&op, ffi, in, out), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_encrypt_add_recipient(op, recipient), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_encrypt_add_signature(op, signer, nullptr), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_encrypt_execute(op), rnp_result_t(RNP_SUCCESS));
    uint8_t *buf = nullptr;
    size_t len = 0;
    QCOMPARE(rnp_output_memory_get_buf(out, &buf, &len, false), rnp_result_t(RNP_SUCCESS));
    const QByteArray message((char*)buf, len);
    rnp_op_encrypt_destroy(op);
    rnp_output_destroy(out);
    rnp_input_destroy(in);

    const QString signerId = keyid(signer);
    QCOMPARE(rnp_key_remove(signer, removal), rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_destroy(signer);
    rnp_key_handle_destroy(recipient);
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/pubring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_PUBLIC_KEYS));
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/secring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_ffi_destroy(ffi);

    Plugin plugin;
    QList<Rnp::Signature> signatures;
    QCOMPARE(plugin.m_rnp.decrypt(message, &signatures), plaintext);
    QCOMPARE(signatures.size(), 1);
    QCOMPARE(int(signatures.at(0).status), status);
    QCOMPARE(signatures.at(0).keyid, signerId);
}

// A signature by a signing subkey, verified with a reference to its primary key.
void tst_Rnp::verifySubkeySignature()
{
    rnp_ffi_t ffi = nullptr;
    QCOMPARE(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX), rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_t primary = nullptr;
    QCOMPARE(rnp_generate_key_rsa(ffi, 2048, 0, "Signer <signer@example.invalid>",
                                  nullptr, &primary),
             rnp_result_t(RNP_SUCCESS));
    rnp_op_generate_t generate = nullptr;
    QCOMPARE(rnp_op_generate_subkey_create(&generate, ffi, primary, "RSA"),
             rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_generate_set_bits(generate, 2048), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_generate_add_usage(generate, "sign"), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_generate_execute(generate), rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_t sub = nullptr;
    QCOMPARE(rnp_op_generate_get_key(generate, &sub), rnp_result_t(RNP_SUCCESS));
    rnp_op_generate_destroy(generate);
    const QString id = keyid(primary);
    const QString primaryFingerprint = fingerprint(primary);
    const QString subFingerprint = fingerprint(sub);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(primary);
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/pubring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_PUBLIC_KEYS));
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/secring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_ffi_destroy(ffi);

    Plugin plugin;
    const QByteArray data("signed by a subkey");
    QByteArray signature;
    QCOMPARE(plugin.sign(data, Crypto::Key(subFingerprint, id, plugin.name()),
                         Crypto::CryptoManager::SignaturePaddingNone,
                         Crypto::CryptoManager::DigestUnknown,
                         QVariantMap(), &signature).code(),
             Crypto::Result::Succeeded);

    Crypto::CryptoManager::VerificationStatus status;
    QCOMPARE(plugin.verify(signature, data, Crypto::Key(primaryFingerprint, id, plugin.name()),
                           Crypto::CryptoManager::SignaturePaddingNone,
                           Crypto::CryptoManager::DigestUnknown,
                           QVariantMap(), &status).code(),
             Crypto::Result::Succeeded);
    QCOMPARE(int(status), int(Crypto::CryptoManager::VerificationSucceeded));
}

// The key that import returns is the primary key; librnp encrypts to
// its encryption subkey.
void tst_Rnp::encryptToImportedKey()
{
    QString id;
    QStringList fingerprints;
    const QByteArray data = exportedKey(RNP_KEY_EXPORT_SECRET, &id, &fingerprints);
    QVERIFY(!data.isEmpty());

    Plugin plugin;
    Crypto::Key key;
    QCOMPARE(plugin.importAndStoreKey(data, Crypto::Key(), QByteArray(), QVariantMap(),
                                      &key).code(),
             Crypto::Result::Succeeded);
    QCOMPARE(key.name(), fingerprints.at(0));
    const Crypto::Key reference(key.name(), key.collectionName(), plugin.name());
    const QByteArray plaintext("to the imported key");
    QByteArray encrypted;
    QByteArray tag;
    QCOMPARE(plugin.encrypt(plaintext, QByteArray(), reference,
                            Crypto::CryptoManager::BlockModeUnknown,
                            Crypto::CryptoManager::EncryptionPaddingNone, QByteArray(),
                            QVariantMap(), &encrypted, &tag).code(),
             Crypto::Result::Succeeded);
    QByteArray decrypted;
    Crypto::CryptoManager::VerificationStatus status;
    QCOMPARE(plugin.decrypt(encrypted, QByteArray(), reference,
                            Crypto::CryptoManager::BlockModeUnknown,
                            Crypto::CryptoManager::EncryptionPaddingNone, QByteArray(),
                            QByteArray(), QVariantMap(), &decrypted, &status).code(),
             Crypto::Result::Succeeded);
    QCOMPARE(decrypted, plaintext);
}

// A key that cannot encrypt and has no encryption subkey is refused.
void tst_Rnp::encryptWithoutEncryptionKey()
{
    rnp_ffi_t ffi = nullptr;
    QCOMPARE(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX), rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_t primary = nullptr;
    QCOMPARE(rnp_generate_key_rsa(ffi, 2048, 0, "Signer <signer@example.invalid>",
                                  nullptr, &primary),
             rnp_result_t(RNP_SUCCESS));
    const QString id = keyid(primary);
    const QString primaryFingerprint = fingerprint(primary);
    rnp_key_handle_destroy(primary);
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/pubring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_PUBLIC_KEYS));
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/secring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_ffi_destroy(ffi);

    Plugin plugin;
    QByteArray encrypted;
    QByteArray tag;
    const Crypto::Result result
        = plugin.encrypt(QByteArray("no recipient"), QByteArray(),
                         Crypto::Key(primaryFingerprint, id, plugin.name()),
                         Crypto::CryptoManager::BlockModeUnknown,
                         Crypto::CryptoManager::EncryptionPaddingNone, QByteArray(),
                         QVariantMap(), &encrypted, &tag);
    QCOMPARE(result.code(), Crypto::Result::Failed);
    QCOMPARE(result.errorCode(), Crypto::Result::CryptoPluginEncryptionError);
    QVERIFY(encrypted.isEmpty());
}

// A primary key that only certifies signs with its signing subkey,
// chosen by librnp.
void tst_Rnp::signWithSigningSubkey()
{
    rnp_ffi_t ffi = nullptr;
    QCOMPARE(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX), rnp_result_t(RNP_SUCCESS));
    rnp_op_generate_t generate = nullptr;
    QCOMPARE(rnp_op_generate_create(&generate, ffi, "RSA"), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_generate_set_bits(generate, 2048), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_generate_clear_usage(generate), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_generate_add_usage(generate, "certify"), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_generate_set_userid(generate, "Certifier <certifier@example.invalid>"),
             rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_generate_execute(generate), rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_t primary = nullptr;
    QCOMPARE(rnp_op_generate_get_key(generate, &primary), rnp_result_t(RNP_SUCCESS));
    rnp_op_generate_destroy(generate);
    bool canSign = true;
    QCOMPARE(rnp_key_allows_usage(primary, "sign", &canSign), rnp_result_t(RNP_SUCCESS));
    QVERIFY(!canSign);
    QCOMPARE(rnp_op_generate_subkey_create(&generate, ffi, primary, "RSA"),
             rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_generate_set_bits(generate, 2048), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_generate_clear_usage(generate), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_generate_add_usage(generate, "sign"), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_generate_execute(generate), rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_t sub = nullptr;
    QCOMPARE(rnp_op_generate_get_key(generate, &sub), rnp_result_t(RNP_SUCCESS));
    rnp_op_generate_destroy(generate);
    const QString id = keyid(primary);
    const QString subFingerprint = fingerprint(sub);
    const QString primaryFingerprint = fingerprint(primary);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(primary);
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/pubring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_PUBLIC_KEYS));
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/secring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_SECRET_KEYS));

    Plugin plugin;
    Rnp::Key keys[2];
    keys[0] = plugin.m_rnp.secretKeyring().key(
        Crypto::Key(primaryFingerprint, id, plugin.name()));
    const QByteArray data("signed through the primary key");
    const QByteArray signature = plugin.m_rnp.sign(data, keys, false);
    QVERIFY(!signature.isEmpty());

    // The signature verifies and its issuer is the signing subkey.
    rnp_input_t in = nullptr;
    QCOMPARE(rnp_input_from_memory(&in, (const uint8_t*)data.data(), data.length(), false),
             rnp_result_t(RNP_SUCCESS));
    rnp_input_t sig = nullptr;
    QCOMPARE(rnp_input_from_memory(&sig, (const uint8_t*)signature.data(),
                                   signature.length(), false),
             rnp_result_t(RNP_SUCCESS));
    rnp_op_verify_t verify = nullptr;
    QCOMPARE(rnp_op_verify_detached_create(&verify, ffi, in, sig), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_op_verify_execute(verify), rnp_result_t(RNP_SUCCESS));
    rnp_op_verify_signature_t vsig = nullptr;
    QCOMPARE(rnp_op_verify_get_signature_at(verify, 0, &vsig), rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_t signer = nullptr;
    QCOMPARE(rnp_op_verify_signature_get_key(vsig, &signer), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(fingerprint(signer), subFingerprint);
    rnp_key_handle_destroy(signer);
    rnp_op_verify_destroy(verify);
    rnp_input_destroy(sig);
    rnp_input_destroy(in);
    rnp_ffi_destroy(ffi);
}

void tst_Rnp::keyMetadata_data()
{
    QTest::addColumn<uint>("creation");
    QTest::addColumn<uint>("expiration");
    QTest::addColumn<QString>("expired");

    QTest::newRow("expiring") << 0u << 365u * 24 * 3600 << QStringLiteral("false");
    QTest::newRow("not expiring") << 0u << 0u << QStringLiteral("false");
    // Created on 2020-01-01, valid for one day.
    QTest::newRow("expired") << 1577836800u << 24u * 3600 << QStringLiteral("true");
}

// The filter data of a primary key with two user IDs.
void tst_Rnp::keyMetadata()
{
    QFETCH(uint, creation);
    QFETCH(uint, expiration);
    QFETCH(QString, expired);

    rnp_ffi_t ffi = nullptr;
    QCOMPARE(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX), rnp_result_t(RNP_SUCCESS));
    if (creation)
        QCOMPARE(rnp_set_timestamp(ffi, creation), rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_t primary = nullptr;
    QCOMPARE(rnp_generate_key_rsa(ffi, 2048, 2048, "Test <test@example.invalid>",
                                  nullptr, &primary),
             rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_key_add_uid(primary, "other@example.invalid", nullptr, 0, 0, false),
             rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_key_set_expiration(primary, expiration), rnp_result_t(RNP_SUCCESS));
    uint32_t created = 0;
    QCOMPARE(rnp_key_get_creation(primary, &created), rnp_result_t(RNP_SUCCESS));
    const QString id = keyid(primary);
    rnp_key_handle_destroy(primary);
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/pubring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_PUBLIC_KEYS));
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/secring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_ffi_destroy(ffi);

    Plugin plugin;
    const Crypto::Key key = plugin.m_rnp.publicKeyring().key(id).toCryptoKey(plugin.name());
    QCOMPARE(key.filterData(QStringLiteral("Expired")), expired);
    QCOMPARE(key.filterData(QStringLiteral("Creation-Date")),
             QDateTime::fromTime_t(created).toString());
    QCOMPARE(key.filterData(QStringLiteral("Expire-Date")),
             expiration ? QDateTime::fromTime_t(created + expiration).toString() : QString());
    QCOMPARE(key.filterData(QStringLiteral("User-Emails")),
             QStringLiteral("test@example.invalid,other@example.invalid"));

    Secrets::Secret::FilterData filter;
    filter.insert(QStringLiteral("email"), QStringLiteral("test@example.invalid"));
    QVector<Secrets::Secret::Identifier> identifiers;
    QCOMPARE(plugin.findSecrets(id, filter, Secrets::StoragePlugin::OperatorAnd,
                                &identifiers).code(),
             Secrets::Result::Succeeded);
    bool found = false;
    for (const Secrets::Secret::Identifier &identifier : identifiers)
        found = found || identifier.collectionName() == id;
    QVERIFY(found);
}

void tst_Rnp::findSecrets_data()
{
    QTest::addColumn<bool>("all");

    QTest::newRow("named collection") << false;
    QTest::newRow("import") << true;
}

// Two keys; the search in the collection of the first finds the first,
// the search in "import" finds both.
void tst_Rnp::findSecrets()
{
    QFETCH(bool, all);

    rnp_ffi_t ffi = nullptr;
    QCOMPARE(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX), rnp_result_t(RNP_SUCCESS));
    QStringList ids;
    QStringList fingerprints;
    QStringList collections;
    const QStringList users = QStringList() << QStringLiteral("First <first@example.invalid>")
                                            << QStringLiteral("Second <second@example.invalid>");
    for (const QString &user : users) {
        rnp_key_handle_t primary = nullptr;
        QCOMPARE(rnp_generate_key_rsa(ffi, 2048, 2048, user.toUtf8().constData(),
                                      nullptr, &primary),
                 rnp_result_t(RNP_SUCCESS));
        rnp_key_handle_t sub = nullptr;
        QCOMPARE(rnp_key_get_subkey_at(primary, 0, &sub), rnp_result_t(RNP_SUCCESS));
        ids << keyid(primary);
        fingerprints << fingerprint(primary) << fingerprint(sub);
        collections << keyid(primary) << keyid(primary);
        rnp_key_handle_destroy(sub);
        rnp_key_handle_destroy(primary);
    }
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/pubring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_PUBLIC_KEYS));
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/secring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_ffi_destroy(ffi);

    Plugin plugin;
    QVector<Secrets::Secret::Identifier> identifiers;
    QCOMPARE(plugin.findSecrets(all ? QStringLiteral("import") : ids.at(0),
                                Secrets::Secret::FilterData(),
                                Secrets::StoragePlugin::OperatorAnd, &identifiers).code(),
             Secrets::Result::Succeeded);
    QStringList names;
    QStringList collectionNames;
    for (const Secrets::Secret::Identifier &identifier : identifiers) {
        names << identifier.name();
        collectionNames << identifier.collectionName();
    }
    if (!all) {
        fingerprints = fingerprints.mid(0, 2);
        collections = collections.mid(0, 2);
    }
    QCOMPARE(names, fingerprints);
    QCOMPARE(collectionNames, collections);
}

void tst_Rnp::keyringSaved_data()
{
    QTest::addColumn<bool>("created");
    QTest::addColumn<bool>("failing");

    QTest::newRow("written") << false << false;
    QTest::newRow("created") << true << false;
    QTest::newRow("failed write") << false << true;
}

// A subkey is removed and the keyring saved. A new file is private; a
// write that fails, here on a file size limit, leaves the file as it was.
void tst_Rnp::keyringSaved()
{
    QFETCH(bool, created);
    QFETCH(bool, failing);

    QString id;
    QStringList fingerprints;
    QVERIFY(generateKey(&id, &fingerprints));
    const QString path = m_home->path() + QStringLiteral("/.rnp/pubring.kbx");

    struct rlimit limit;
    QCOMPARE(getrlimit(RLIMIT_FSIZE, &limit), 0);
    struct rlimit low = limit;
    low.rlim_cur = 256;
    void (*handler)(int) = signal(SIGXFSZ, SIG_IGN);
    {
        Rnp rnp(Rnp::RNP_NATIVE);
        Rnp::Key sub = rnp.publicKeyring().fromFingerprint(fingerprints.at(1));
        QVERIFY(rnp.publicKeyring().remove(sub));
        if (created)
            QVERIFY(QFile::remove(path));
        if (failing)
            QCOMPARE(setrlimit(RLIMIT_FSIZE, &low), 0);
    }
    QCOMPARE(setrlimit(RLIMIT_FSIZE, &limit), 0);
    signal(SIGXFSZ, handler);

    const QStringList saved = failing ? fingerprints : QStringList() << fingerprints.at(0);
    QCOMPARE(savedFingerprints(QStringLiteral("pubring.kbx"), RNP_LOAD_SAVE_PUBLIC_KEYS), saved);
    QCOMPARE(QFile::permissions(path), QFile::ReadOwner | QFile::WriteOwner
             | QFile::ReadUser | QFile::WriteUser);
}

void tst_Rnp::removalSaved_data()
{
    QTest::addColumn<bool>("subkey");

    QTest::newRow("key") << false;
    QTest::newRow("subkey") << true;
}

// The keyring files change while the plugin is still alive; the second key stays.
void tst_Rnp::removalSaved()
{
    QFETCH(bool, subkey);

    rnp_ffi_t ffi = nullptr;
    QCOMPARE(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX), rnp_result_t(RNP_SUCCESS));
    QString id;
    QStringList fingerprints;
    const QStringList users = QStringList() << QStringLiteral("First <first@example.invalid>")
                                            << QStringLiteral("Second <second@example.invalid>");
    for (const QString &user : users) {
        rnp_key_handle_t primary = nullptr;
        QCOMPARE(rnp_generate_key_rsa(ffi, 2048, 2048, user.toUtf8().constData(),
                                      nullptr, &primary),
                 rnp_result_t(RNP_SUCCESS));
        rnp_key_handle_t sub = nullptr;
        QCOMPARE(rnp_key_get_subkey_at(primary, 0, &sub), rnp_result_t(RNP_SUCCESS));
        if (id.isEmpty())
            id = keyid(primary);
        fingerprints << fingerprint(primary) << fingerprint(sub);
        rnp_key_handle_destroy(sub);
        rnp_key_handle_destroy(primary);
    }
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/pubring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_PUBLIC_KEYS));
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/secring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_ffi_destroy(ffi);

    Plugin plugin;
    QCOMPARE(plugin.removeSecret(id, subkey ? fingerprints.at(1) : QString()).code(),
             Secrets::Result::Succeeded);
    QStringList remaining = fingerprints.mid(2);
    if (subkey)
        remaining.prepend(fingerprints.at(0));
    QCOMPARE(savedFingerprints(QStringLiteral("pubring.kbx"), RNP_LOAD_SAVE_PUBLIC_KEYS),
             remaining);
    QCOMPARE(savedFingerprints(QStringLiteral("secring.kbx"), RNP_LOAD_SAVE_SECRET_KEYS),
             remaining);
}

void tst_Rnp::storedKey_data()
{
    QTest::addColumn<int>("index");
    QTest::addColumn<bool>("secret");
    QTest::addColumn<QString>("secretKeyring");
    QTest::addColumn<int>("errorCode");

    const QString kept = QStringLiteral("kept");
    QTest::newRow("primary") << 0 << false << kept << int(Crypto::Result::NoError);
    QTest::newRow("subkey") << 1 << false << kept << int(Crypto::Result::NoError);
    QTest::newRow("secret") << 0 << true << kept << int(Crypto::Result::NoError);
    QTest::newRow("no secret key") << 0 << true << QStringLiteral("removed")
                                   << int(Crypto::Result::InvalidKeyIdentifier);
    QTest::newRow("unreadable keyring") << 0 << true << QStringLiteral("unreadable")
                                        << int(Crypto::Result::StorageError);
    QTest::newRow("unknown") << -1 << false << kept
                             << int(Crypto::Result::InvalidKeyIdentifier);
}

// The public keyring is loaded first, as the daemon lists the
// collections when it starts; a key is then found without its
// secret part when the secret keyring is removed.
void tst_Rnp::storedKey()
{
    QFETCH(int, index);
    QFETCH(bool, secret);
    QFETCH(QString, secretKeyring);
    QFETCH(int, errorCode);

    QString id;
    QStringList fingerprints;
    QVERIFY(generateKey(&id, &fingerprints));
    QFile secring(m_home->path() + QStringLiteral("/.rnp/secring.kbx"));
    if (secretKeyring == QStringLiteral("removed")) {
        QVERIFY(secring.remove());
    } else if (secretKeyring == QStringLiteral("unreadable")) {
        QVERIFY(secring.open(QIODevice::WriteOnly));
        QCOMPARE(secring.write("not a keyring"), qint64(13));
        secring.close();
    }
    const QString fp = index < 0 ? QString(40, QLatin1Char('0')) : fingerprints.at(index);

    Plugin plugin;
    QStringList names;
    QCOMPARE(plugin.collectionNames(&names).code(), Secrets::Result::Succeeded);
    Crypto::Key key;
    const Crypto::Result result
        = plugin.storedKey(Crypto::Key::Identifier(fp, id, plugin.name()),
                           secret ? Crypto::Key::SecretKeyData : Crypto::Key::PublicKeyData,
                           QVariantMap(), &key);
    QCOMPARE((int)result.errorCode(), errorCode);
    if (errorCode == Crypto::Result::NoError) {
        QCOMPARE(key.name(), fp);
        QCOMPARE(key.collectionName(), id);
        QCOMPARE(key.storagePluginName(), plugin.name());
    }
}

void tst_Rnp::importAndStoreKey_data()
{
    QTest::addColumn<uint>("flags");
    QTest::addColumn<int>("imports");
    QTest::addColumn<bool>("fromFile");
    QTest::addColumn<bool>("v6");

    QTest::newRow("public key") << uint(RNP_KEY_EXPORT_PUBLIC) << 1 << false << false;
    QTest::newRow("secret key") << uint(RNP_KEY_EXPORT_SECRET) << 1 << false << false;
    QTest::newRow("same key twice") << uint(RNP_KEY_EXPORT_SECRET) << 2 << false << false;
    QTest::newRow("secret key from file") << uint(RNP_KEY_EXPORT_SECRET) << 1 << true << false;
    QTest::newRow("version 6 public key") << uint(RNP_KEY_EXPORT_PUBLIC) << 1 << false << true;
    QTest::newRow("version 6 secret key") << uint(RNP_KEY_EXPORT_SECRET) << 1 << false << true;
}

// The keyring files hold the stored and the imported key while the
// plugin is still alive.
void tst_Rnp::importAndStoreKey()
{
    QFETCH(uint, flags);
    QFETCH(int, imports);
    QFETCH(bool, fromFile);
    QFETCH(bool, v6);

    QString id;
    QStringList stored;
    QVERIFY(generateKey(&id, &stored));
    QString importedId;
    QStringList imported;
    QByteArray data = exportedKey(flags, &importedId, &imported, v6);
    QVERIFY(!data.isEmpty());
    if (fromFile) {
        QFile file(m_home->path() + QStringLiteral("/key.asc"));
        QVERIFY(file.open(QIODevice::WriteOnly));
        QCOMPARE(file.write(data), qint64(data.size()));
        file.close();
        data = "file://" + file.fileName().toLocal8Bit();
    }

    Plugin plugin;
    Crypto::Key key;
    for (int i = 0; i < imports; i++) {
        QCOMPARE(plugin.importAndStoreKey(data, Crypto::Key(), QByteArray(), QVariantMap(),
                                          &key).code(),
                 Crypto::Result::Succeeded);
    }
    QCOMPARE(key.name(), imported.at(0));
    QCOMPARE(key.collectionName(), importedId);
    QStringList names;
    QCOMPARE(plugin.collectionNames(&names).code(), Secrets::Result::Succeeded);
    QVERIFY(names.contains(importedId));

    QStringList pub = savedFingerprints(QStringLiteral("pubring.kbx"),
                                        RNP_LOAD_SAVE_PUBLIC_KEYS);
    pub.sort();
    QStringList expected = stored + imported;
    expected.sort();
    QCOMPARE(pub, expected);
    QStringList sec = savedFingerprints(QStringLiteral("secring.kbx"),
                                        RNP_LOAD_SAVE_SECRET_KEYS);
    sec.sort();
    if (flags != RNP_KEY_EXPORT_SECRET) {
        expected = stored;
        expected.sort();
    }
    QCOMPARE(sec, expected);
}

void tst_Rnp::importFailure_data()
{
    QTest::addColumn<bool>("keyData");
    QTest::addColumn<bool>("readable");
    QTest::addColumn<int>("errorCode");
    QTest::addColumn<bool>("missingFile");

    QTest::newRow("no key") << false << true
                            << int(Crypto::Result::CryptoPluginKeyImportError) << false;
    QTest::newRow("unreadable keyring") << true << false
                                        << int(Crypto::Result::StorageError) << false;
    QTest::newRow("missing file") << false << true
                                  << int(Crypto::Result::CryptoPluginKeyImportError) << true;
}

// A failed import leaves the keyring file as it was.
void tst_Rnp::importFailure()
{
    QFETCH(bool, keyData);
    QFETCH(bool, readable);
    QFETCH(int, errorCode);
    QFETCH(bool, missingFile);

    QString id;
    QStringList fingerprints;
    QVERIFY(generateKey(&id, &fingerprints));
    QFile pubring(m_home->path() + QStringLiteral("/.rnp/pubring.kbx"));
    if (!readable) {
        QVERIFY(pubring.open(QIODevice::WriteOnly));
        QCOMPARE(pubring.write("not a keyring"), qint64(13));
        pubring.close();
    }
    QVERIFY(pubring.open(QIODevice::ReadOnly));
    const QByteArray before = pubring.readAll();
    pubring.close();
    QString importedId;
    QStringList imported;
    const QByteArray data = keyData
        ? exportedKey(RNP_KEY_EXPORT_PUBLIC, &importedId, &imported)
        : missingFile
        ? "file://" + m_home->path().toLocal8Bit() + "/missing.asc"
        : QByteArray("not a key");

    Plugin plugin;
    Crypto::Key key;
    const Crypto::Result result
        = plugin.importAndStoreKey(data, Crypto::Key(), QByteArray(), QVariantMap(), &key);
    QCOMPARE((int)result.errorCode(), errorCode);
    QVERIFY(pubring.open(QIODevice::ReadOnly));
    QCOMPARE(pubring.readAll(), before);
}

// A first import creates the missing key home, owner-only.
void tst_Rnp::importCreatesHome()
{
    QVERIFY(QDir(m_home->path()).rmdir(QStringLiteral(".rnp")));
    QString importedId;
    QStringList imported;
    const QByteArray data = exportedKey(RNP_KEY_EXPORT_SECRET, &importedId, &imported);
    QVERIFY(!data.isEmpty());

    Plugin plugin;
    Crypto::Key key;
    QCOMPARE(plugin.importAndStoreKey(data, Crypto::Key(), QByteArray(), QVariantMap(),
                                      &key).code(),
             Crypto::Result::Succeeded);
    QCOMPARE(QFileInfo(m_home->path() + QStringLiteral("/.rnp")).permissions(),
             QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner
             | QFile::ReadUser | QFile::WriteUser | QFile::ExeUser);
    QStringList pub = savedFingerprints(QStringLiteral("pubring.kbx"),
                                        RNP_LOAD_SAVE_PUBLIC_KEYS);
    pub.sort();
    imported.sort();
    QCOMPARE(pub, imported);
}

void tst_Rnp::capabilityFilters_data()
{
    QTest::addColumn<QString>("filter");
    QTest::addColumn<QString>("value");
    QTest::addColumn<QStringList>("expected");

    QTest::newRow("canSign true") << QStringLiteral("canSign") << QStringLiteral("true")
                                  << (QStringList() << "rsa" << "ed25519");
    QTest::newRow("canSign false") << QStringLiteral("canSign") << QStringLiteral("false")
                                   << (QStringList() << "rsa sub" << "cv25519"
                                       << "contact" << "contact sub");
    QTest::newRow("canEncrypt true") << QStringLiteral("canEncrypt") << QStringLiteral("true")
                                     << (QStringList() << "rsa sub" << "cv25519"
                                         << "contact sub");
    QTest::newRow("canEncrypt false") << QStringLiteral("canEncrypt") << QStringLiteral("false")
                                      << (QStringList() << "rsa" << "ed25519" << "contact");
}

// Own RSA and Ed25519 keys, and the public key of a contact.
void tst_Rnp::capabilityFilters()
{
    QFETCH(QString, filter);
    QFETCH(QString, value);
    QFETCH(QStringList, expected);

    rnp_ffi_t ffi = nullptr;
    QCOMPARE(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX), rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_t rsa = nullptr;
    QCOMPARE(rnp_generate_key_rsa(ffi, 2048, 2048, "RSA <rsa@example.invalid>", nullptr, &rsa),
             rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_t ed25519 = nullptr;
    QCOMPARE(rnp_generate_key_25519(ffi, "Ed25519 <ed25519@example.invalid>", nullptr,
                                    &ed25519),
             rnp_result_t(RNP_SUCCESS));
    QString contactId;
    QStringList contact;
    const QByteArray data = exportedKey(RNP_KEY_EXPORT_PUBLIC, &contactId, &contact);
    QVERIFY(!data.isEmpty());
    rnp_input_t in = nullptr;
    QCOMPARE(rnp_input_from_memory(&in, (const uint8_t*)data.data(), data.length(), false),
             rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_import_keys(ffi, in, RNP_LOAD_SAVE_PUBLIC_KEYS, nullptr),
             rnp_result_t(RNP_SUCCESS));
    rnp_input_destroy(in);

    QMap<QString, QString> fingerprints;
    rnp_key_handle_t sub = nullptr;
    fingerprints.insert(QStringLiteral("rsa"), fingerprint(rsa));
    QCOMPARE(rnp_key_get_subkey_at(rsa, 0, &sub), rnp_result_t(RNP_SUCCESS));
    fingerprints.insert(QStringLiteral("rsa sub"), fingerprint(sub));
    rnp_key_handle_destroy(sub);
    fingerprints.insert(QStringLiteral("ed25519"), fingerprint(ed25519));
    QCOMPARE(rnp_key_get_subkey_at(ed25519, 0, &sub), rnp_result_t(RNP_SUCCESS));
    fingerprints.insert(QStringLiteral("cv25519"), fingerprint(sub));
    rnp_key_handle_destroy(sub);
    fingerprints.insert(QStringLiteral("contact"), contact.at(0));
    fingerprints.insert(QStringLiteral("contact sub"), contact.at(1));
    rnp_key_handle_destroy(ed25519);
    rnp_key_handle_destroy(rsa);
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/pubring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_PUBLIC_KEYS));
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/secring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_SECRET_KEYS));
    rnp_ffi_destroy(ffi);

    Plugin plugin;
    Secrets::Secret::FilterData filterData;
    filterData.insert(filter, value);
    QVector<Secrets::Secret::Identifier> identifiers;
    QCOMPARE(plugin.findSecrets(QStringLiteral("import"), filterData,
                                Secrets::StoragePlugin::OperatorAnd, &identifiers).code(),
             Secrets::Result::Succeeded);
    QStringList found;
    for (const Secrets::Secret::Identifier &identifier : identifiers)
        found << identifier.name();
    found.sort();
    QStringList wanted;
    for (const QString &label : expected)
        wanted << fingerprints.value(label);
    wanted.sort();
    QCOMPARE(found, wanted);
}

void tst_Rnp::keyAlgorithm_data()
{
    QTest::addColumn<QByteArray>("primaryAlg");
    QTest::addColumn<QByteArray>("subkeyAlg");
    QTest::addColumn<QByteArray>("primaryCurve");
    QTest::addColumn<QByteArray>("subkeyCurve");
    QTest::addColumn<int>("primaryAlgorithm");
    QTest::addColumn<int>("subkeyAlgorithm");

    QTest::newRow("RSA") << QByteArray("RSA") << QByteArray("RSA")
                         << QByteArray() << QByteArray()
                         << int(Crypto::CryptoManager::AlgorithmRsa)
                         << int(Crypto::CryptoManager::AlgorithmRsa);
    QTest::newRow("Ed25519") << QByteArray("ED25519") << QByteArray("X25519")
                             << QByteArray() << QByteArray()
                             << int(Crypto::CryptoManager::AlgorithmEdDsa)
                             << int(Crypto::CryptoManager::AlgorithmEcDh);
    QTest::newRow("legacy Ed25519") << QByteArray("EDDSA") << QByteArray("ECDH")
                                    << QByteArray() << QByteArray("Curve25519")
                                    << int(Crypto::CryptoManager::AlgorithmEdDsa)
                                    << int(Crypto::CryptoManager::AlgorithmEcDh);
    QTest::newRow("NIST P-256") << QByteArray("ECDSA") << QByteArray("ECDH")
                                << QByteArray("NIST P-256") << QByteArray("NIST P-256")
                                << int(Crypto::CryptoManager::AlgorithmEcDsa)
                                << int(Crypto::CryptoManager::AlgorithmEcDh);
}

void tst_Rnp::keyAlgorithm()
{
    QFETCH(QByteArray, primaryAlg);
    QFETCH(QByteArray, subkeyAlg);
    QFETCH(QByteArray, primaryCurve);
    QFETCH(QByteArray, subkeyCurve);
    QFETCH(int, primaryAlgorithm);
    QFETCH(int, subkeyAlgorithm);

    rnp_ffi_t ffi = nullptr;
    QCOMPARE(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX), rnp_result_t(RNP_SUCCESS));
    const uint32_t bits = primaryAlg == "RSA" ? 2048 : 0;
    rnp_key_handle_t primary = nullptr;
    QCOMPARE(rnp_generate_key_ex(ffi, primaryAlg.constData(), subkeyAlg.constData(), bits, bits,
                                 primaryCurve.isEmpty() ? nullptr : primaryCurve.constData(),
                                 subkeyCurve.isEmpty() ? nullptr : subkeyCurve.constData(),
                                 "Test <test@example.invalid>", nullptr, &primary),
             rnp_result_t(RNP_SUCCESS));
    rnp_key_handle_t sub = nullptr;
    QCOMPARE(rnp_key_get_subkey_at(primary, 0, &sub), rnp_result_t(RNP_SUCCESS));
    const QString primaryFp = fingerprint(primary);
    const QString subkeyFp = fingerprint(sub);
    rnp_key_handle_destroy(sub);
    rnp_key_handle_destroy(primary);
    QVERIFY(saveKeyring(ffi, QStringLiteral(".rnp/pubring.kbx"),
                        RNP_KEYSTORE_KBX, RNP_LOAD_SAVE_PUBLIC_KEYS));
    rnp_ffi_destroy(ffi);

    Plugin plugin;
    const Crypto::Key key = plugin.m_rnp.publicKeyring().fromFingerprint(primaryFp)
        .toCryptoKey(plugin.name());
    QCOMPARE((int)key.algorithm(), primaryAlgorithm);
    const Crypto::Key subkey = plugin.m_rnp.publicKeyring().fromFingerprint(subkeyFp)
        .toCryptoKey(plugin.name());
    QCOMPARE((int)subkey.algorithm(), subkeyAlgorithm);
}

static QStringList logMessages;
static void keepMessage(QtMsgType, const QMessageLogContext &, const QString &message)
{
    logMessages << message;
}

static Crypto::KeyPairGenerationParameters rsaParameters(int bits, const QVariantMap &params)
{
    Crypto::RsaKeyPairGenerationParameters rsa;
    rsa.setModulusLength(bits);
    rsa.setCustomParameters(params);
    return rsa;
}

static Crypto::KeyPairGenerationParameters customParameters(const QVariantMap &params)
{
    Crypto::KeyPairGenerationParameters custom;
    custom.setKeyPairType(Crypto::KeyPairGenerationParameters::KeyPairCustom);
    custom.setCustomParameters(params);
    return custom;
}

static Crypto::Key importTemplate()
{
    Crypto::Key keyTemplate;
    keyTemplate.setIdentifier(Crypto::Key::Identifier(QStringLiteral("new"),
                                                      QStringLiteral("import"),
                                                      QString()));
    return keyTemplate;
}

void tst_Rnp::generateAndStoreKey_data()
{
    QTest::addColumn<QVariantMap>("params");
    QTest::addColumn<QByteArray>("passphrase");
    QTest::addColumn<uint>("expiration");
    QTest::addColumn<uint>("bits");

    const QVariantMap user{{"name", "Test"}, {"email", "test@example.invalid"}};
    QVariantMap params = user;
    params.insert("passphrase", "synthetic-generate");
    QTest::newRow("protected") << params << QByteArray("synthetic-generate")
                               << uint(2 * 365 * 24 * 60 * 60) << 0u;
    params = user;
    params.insert("emptyPassphrase", true);
    params.insert("expire", "3600");
    QTest::newRow("unprotected") << params << QByteArray() << uint(3600) << 0u;
    QTest::newRow("RSA 4096") << params << QByteArray() << uint(3600) << 4096u;
    params = user;
    params.insert("passphrase", "");
    params.insert("expire", "0");
    QTest::newRow("empty passphrase") << params << QByteArray() << uint(0) << 0u;
    // As rnpkeys --expiration.
    const QList<QPair<QString, uint>> notations{
        {"2y", 2u * 365 * 24 * 60 * 60}, {"6M", 6u * 31 * 24 * 60 * 60},
        {"2w", 2u * 7 * 24 * 60 * 60}, {"30d", 30u * 24 * 60 * 60}, {"20h", 20u * 60 * 60},
        {"90", 90u}};
    for (const QPair<QString, uint> &notation : notations) {
        params = user;
        params.insert("emptyPassphrase", true);
        params.insert("expire", notation.first);
        QTest::newRow(qPrintable(QStringLiteral("expire %1").arg(notation.first)))
            << params << QByteArray() << notation.second << 0u;
    }
    // The latest expiry within 32-bit timestamps, an hour before the end.
    const uint latest = std::numeric_limits<uint32_t>::max()
        - uint(QDateTime::currentMSecsSinceEpoch() / 1000) - 3600;
    params = user;
    params.insert("emptyPassphrase", true);
    params.insert("expire", QString::number(latest));
    QTest::newRow("expire before 2106") << params << QByteArray() << latest << 0u;
}

void tst_Rnp::expirationDate_data()
{
    QTest::addColumn<QString>("format");

    QTest::newRow("dashes") << QStringLiteral("yyyy-MM-dd");
    QTest::newRow("slashes") << QStringLiteral("yyyy/MM/dd");
    QTest::newRow("dots") << QStringLiteral("yyyy.MM.dd");
}

// An expiration date counts from local midnight at the start of that day.
void tst_Rnp::expirationDate()
{
    QFETCH(QString, format);

    Plugin plugin;
    const QDate day = QDate::currentDate().addDays(3);
    const qint64 at = QDateTime(day, QTime(0, 0)).toMSecsSinceEpoch() / 1000;
    const qint64 before = QDateTime::currentMSecsSinceEpoch() / 1000;
    Crypto::Key key;
    QCOMPARE(plugin.generateAndStoreKey(importTemplate(),
                                        rsaParameters(3072, {{"name", "Test"},
                                                             {"email", "test@example.invalid"},
                                                             {"emptyPassphrase", true},
                                                             {"expire", day.toString(format)}}),
                                        Crypto::KeyDerivationParameters(),
                                        QVariantMap(), &key).code(),
             Crypto::Result::Succeeded);
    const qint64 after = QDateTime::currentMSecsSinceEpoch() / 1000;
    Rnp::Key primary = plugin.m_rnp.publicKeyring().fromFingerprint(key.name());
    uint32_t expires = 0;
    uint32_t created = 0;
    QCOMPARE(rnp_key_get_expiration(primary, &expires), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_key_get_creation(primary, &created), rnp_result_t(RNP_SUCCESS));
    // The key is created after the expiration is computed.
    QVERIFY(qint64(expires) <= at - before);
    QVERIFY(qint64(expires) >= at - after);
    QVERIFY(qint64(created) + expires <= at + (after - before));
}

// A new key has a primary key to sign and certify and a subkey to
// encrypt: Ed25519 and X25519 of version 6, or RSA of version 4 when
// asked for. A protected key is locked.
void tst_Rnp::generateAndStoreKey()
{
    QFETCH(QVariantMap, params);
    QFETCH(QByteArray, passphrase);
    QFETCH(uint, expiration);
    QFETCH(uint, bits);

    const Crypto::KeyPairGenerationParameters kpg
        = bits ? rsaParameters(bits, params) : customParameters(params);

    logMessages.clear();
    QLoggingCategory::setFilterRules(QStringLiteral("org.sailfish.crypto.rnp.debug=true"));
    QtMessageHandler handler = qInstallMessageHandler(keepMessage);
    Plugin plugin;
    Crypto::Key key;
    const Crypto::Result result = plugin.generateAndStoreKey(importTemplate(), kpg,
                                                             Crypto::KeyDerivationParameters(),
                                                             QVariantMap(), &key);
    qInstallMessageHandler(handler);
    QLoggingCategory::setFilterRules(QString());
    QCOMPARE(result.code(), Crypto::Result::Succeeded);
    if (!passphrase.isEmpty()) {
        for (const QString &message : logMessages)
            QVERIFY(!message.contains(QString::fromUtf8(passphrase)));
    }

    Rnp::Key primary = plugin.m_rnp.publicKeyring().key(key.collectionName());
    QCOMPARE(primary.fingerprint(), key.name());
    const QStringList fingerprints = primary.fingerprints();
    QCOMPARE(fingerprints.size(), 2);
    Rnp::Key sub = plugin.m_rnp.publicKeyring().fromFingerprint(fingerprints.at(1));
    bool allowed = false;
    QCOMPARE(rnp_key_allows_usage(primary, "sign", &allowed), rnp_result_t(RNP_SUCCESS));
    QVERIFY(allowed);
    QCOMPARE(rnp_key_allows_usage(primary, "certify", &allowed), rnp_result_t(RNP_SUCCESS));
    QVERIFY(allowed);
    QCOMPARE(rnp_key_allows_usage(sub, "encrypt", &allowed), rnp_result_t(RNP_SUCCESS));
    QVERIFY(allowed);
    QCOMPARE(rnp_key_allows_usage(sub, "sign", &allowed), rnp_result_t(RNP_SUCCESS));
    QVERIFY(!allowed);
    QCOMPARE(algorithm(primary), QByteArray(bits ? "RSA" : "ED25519"));
    QCOMPARE(algorithm(sub), QByteArray(bits ? "RSA" : "X25519"));
    for (rnp_key_handle_t handle : {rnp_key_handle_t(primary), rnp_key_handle_t(sub)}) {
        if (bits) {
            uint32_t keyBits = 0;
            QCOMPARE(rnp_key_get_bits(handle, &keyBits), rnp_result_t(RNP_SUCCESS));
            QCOMPARE(keyBits, bits);
        }
        QCOMPARE(version(handle), bits ? 4u : 6u);
        uint32_t expires = 1;
        QCOMPARE(rnp_key_get_expiration(handle, &expires), rnp_result_t(RNP_SUCCESS));
        QCOMPARE(expires, uint32_t(expiration));
        bool locked = false;
        QCOMPARE(rnp_key_is_locked(handle, &locked), rnp_result_t(RNP_SUCCESS));
        QCOMPARE(locked, !passphrase.isEmpty());
    }

    QStringList pub = savedFingerprints(QStringLiteral("pubring.kbx"), RNP_LOAD_SAVE_PUBLIC_KEYS);
    QCOMPARE(pub, fingerprints);
    QCOMPARE(savedFingerprints(QStringLiteral("secring.kbx"), RNP_LOAD_SAVE_SECRET_KEYS),
             fingerprints);

    if (passphrase.isEmpty()) {
        Rnp::Key keys[2];
        keys[0] = plugin.m_rnp.publicKeyring().key(key.collectionName());
        const QByteArray data("generated");
        const QByteArray signature = plugin.m_rnp.sign(data, keys, false);
        QVERIFY(!signature.isEmpty());
        const QList<Rnp::Signature> signatures = plugin.m_rnp.verify(data, signature);
        QCOMPARE(signatures.size(), 1);
        QCOMPARE(int(signatures.at(0).status), int(Rnp::Signature::VALID));
        // The primary key signs, its subkey encrypts; librnp does not
        // encrypt to RSA by default.
        if (!bits) {
            Rnp::Key recipients[2];
            recipients[0] = plugin.m_rnp.publicKeyring().fromFingerprint(fingerprints.at(1));
            Rnp::Key none[1];
            QCOMPARE(plugin.m_rnp.decrypt(plugin.m_rnp.encrypt(data, recipients, none, false)),
                     data);
        }
    }

    // The saved secret keys are protected with the passphrase.
    rnp_ffi_t ffi = nullptr;
    rnp_input_t in = nullptr;
    const QString path = m_home->path() + QStringLiteral("/.rnp/secring.kbx");
    QCOMPARE(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_input_from_path(&in, path.toLocal8Bit().constData()), rnp_result_t(RNP_SUCCESS));
    QCOMPARE(rnp_load_keys(ffi, RNP_KEYSTORE_KBX, in, RNP_LOAD_SAVE_SECRET_KEYS),
             rnp_result_t(RNP_SUCCESS));
    rnp_input_destroy(in);
    for (const QString &fp : fingerprints) {
        rnp_key_handle_t handle = nullptr;
        QCOMPARE(rnp_locate_key(ffi, "fingerprint", fp.toLatin1().constData(), &handle),
                 rnp_result_t(RNP_SUCCESS));
        bool prot = false;
        QCOMPARE(rnp_key_is_protected(handle, &prot), rnp_result_t(RNP_SUCCESS));
        QCOMPARE(prot, !passphrase.isEmpty());
        if (prot)
            QCOMPARE(rnp_key_unlock(handle, passphrase.constData()), rnp_result_t(RNP_SUCCESS));
        rnp_key_handle_destroy(handle);
    }
    rnp_ffi_destroy(ffi);
}

void tst_Rnp::generationRefused_data()
{
    QTest::addColumn<Crypto::KeyPairGenerationParameters>("kpg");

    const QVariantMap user{{"name", "Test"}, {"email", "test@example.invalid"},
                           {"emptyPassphrase", true}};
    QTest::newRow("RSA 2048") << rsaParameters(2048, user);
    QTest::newRow("RSA 8192") << rsaParameters(8192, user);
    Crypto::RsaKeyPairGenerationParameters exponent(rsaParameters(3072, user));
    exponent.setPublicExponent(3);
    QTest::newRow("exponent 3") << Crypto::KeyPairGenerationParameters(exponent);
    Crypto::DsaKeyPairGenerationParameters dsa;
    dsa.setModulusLength(3072);
    dsa.setCustomParameters(user);
    QTest::newRow("DSA") << Crypto::KeyPairGenerationParameters(dsa);
    Crypto::EcKeyPairGenerationParameters ec;
    ec.setEllipticCurve(Crypto::CryptoManager::CurveNistP256);
    ec.setCustomParameters(user);
    QTest::newRow("EC") << Crypto::KeyPairGenerationParameters(ec);
    QTest::newRow("unknown") << Crypto::KeyPairGenerationParameters();
    QVariantMap params = user;
    params.remove("name");
    QTest::newRow("no name") << rsaParameters(3072, params);
    params = user;
    params.insert("email", "");
    QTest::newRow("empty email") << rsaParameters(3072, params);
    // 137 years and 2^32 seconds exceed 32 bits, 136 years ends after 2106.
    for (const QVariant &expire : {QVariant(""), QVariant("abc"), QVariant(" 60"),
                                   QVariant("60\n"), QVariant("1x"), QVariant("2y1"),
                                   QVariant("1.5"), QVariant("136y"), QVariant("137y"), QVariant("4294967296"),
                                   QVariant("2020-01-01"), QVariant("2030-02-30"),
                                   QVariant(3600), QVariant(-1), QVariant(qulonglong(1) << 32),
                                   QVariant(1.5)}) {
        params = user;
        params.insert("expire", expire);
        QTest::newRow(qPrintable(QStringLiteral("expire %1 %2")
                                 .arg(QString::fromLatin1(expire.typeName()),
                                      QString::fromLatin1(expire.toString().toUtf8()
                                                          .toPercentEncoding()))))
            << rsaParameters(3072, params);
    }
    params = user;
    params.insert("expire", QString::number(std::numeric_limits<uint32_t>::max()
                                            - uint(QDateTime::currentMSecsSinceEpoch() / 1000) + 1));
    QTest::newRow("expire after 2106") << rsaParameters(3072, params);
    params = user;
    params.insert("passphrase", QByteArray("pass\0word", 9));
    QTest::newRow("passphrase with NUL") << rsaParameters(3072, params);
}

// A refused request creates no key and no keyring file.
void tst_Rnp::generationRefused()
{
    QFETCH(Crypto::KeyPairGenerationParameters, kpg);

    Plugin plugin;
    Crypto::Key key;
    QCOMPARE(plugin.generateAndStoreKey(importTemplate(), kpg, Crypto::KeyDerivationParameters(),
                                        QVariantMap(), &key).code(),
             Crypto::Result::Failed);
    QVERIFY(plugin.m_rnp.publicKeyring().keyids().isEmpty());
    QVERIFY(!QFile::exists(m_home->path() + QStringLiteral("/.rnp/pubring.kbx")));
    QVERIFY(!QFile::exists(m_home->path() + QStringLiteral("/.rnp/secring.kbx")));
}

void tst_Rnp::generateSubkey_data()
{
    QTest::addColumn<uint>("bits");
    QTest::addColumn<bool>("v6");

    QTest::newRow("X25519 for an RSA key") << 0u << false;
    QTest::newRow("RSA for an RSA key") << 3072u << false;
    QTest::newRow("X25519 for a version 6 key") << 0u << true;
    QTest::newRow("RSA for a version 6 key") << 3072u << true;
}

// A subkey of an unprotected key is unprotected, can encrypt and has the
// version of that key.
void tst_Rnp::generateSubkey()
{
    QFETCH(uint, bits);
    QFETCH(bool, v6);

    QString id;
    QStringList fingerprints;
    QVERIFY(generateKey(&id, &fingerprints, nullptr, v6));

    Plugin plugin;
    Crypto::Key keyTemplate;
    keyTemplate.setIdentifier(Crypto::Key::Identifier(QStringLiteral("new"), id, QString()));
    Crypto::Key key;
    QCOMPARE(plugin.generateAndStoreKey(keyTemplate,
                                        bits ? rsaParameters(bits, QVariantMap())
                                             : customParameters(QVariantMap()),
                                        Crypto::KeyDerivationParameters(),
                                        QVariantMap(), &key).code(),
             Crypto::Result::Succeeded);
    QCOMPARE(key.collectionName(), id);
    QVERIFY(!fingerprints.contains(key.name()));
    fingerprints << key.name();
    QCOMPARE(plugin.m_rnp.publicKeyring().key(id).fingerprints(), fingerprints);
    QCOMPARE(savedFingerprints(QStringLiteral("pubring.kbx"), RNP_LOAD_SAVE_PUBLIC_KEYS),
             fingerprints);
    QCOMPARE(savedFingerprints(QStringLiteral("secring.kbx"), RNP_LOAD_SAVE_SECRET_KEYS),
             fingerprints);

    Plugin saved;
    QVERIFY(saved.m_rnp.secretKeyring().isValid());
    Rnp::Key sub = saved.m_rnp.publicKeyring().fromFingerprint(key.name());
    QVERIFY(sub.hasSecret());
    QVERIFY(!sub.isProtected());
    bool allowed = false;
    QCOMPARE(rnp_key_allows_usage(sub, "encrypt", &allowed), rnp_result_t(RNP_SUCCESS));
    QVERIFY(allowed);
    QCOMPARE(algorithm(sub), QByteArray(bits ? "RSA" : "X25519"));
    QCOMPARE(version(sub), v6 ? 6u : 4u);
    if (bits) {
        uint32_t keyBits = 0;
        QCOMPARE(rnp_key_get_bits(sub, &keyBits), rnp_result_t(RNP_SUCCESS));
        QCOMPARE(keyBits, bits);
    } else {
        // Also for the primary key: librnp passes over an RSA subkey.
        const QByteArray data("subkey");
        for (const QString &fp : {key.name(), fingerprints.at(0)}) {
            Rnp::Key recipients[2];
            recipients[0] = saved.m_rnp.publicKeyring().fromFingerprint(fp);
            Rnp::Key none[1];
            QCOMPARE(saved.m_rnp.decrypt(saved.m_rnp.encrypt(data, recipients, none, false)),
                     data);
        }
    }
}

void tst_Rnp::subkeyRefused_data()
{
    QTest::addColumn<bool>("publicOnly");
    QTest::addColumn<bool>("subkeyId");

    QTest::newRow("unknown key") << false << false;
    QTest::newRow("public key only") << true << false;
    QTest::newRow("subkey ID") << false << true;
}

void tst_Rnp::subkeyRefused()
{
    QFETCH(bool, publicOnly);
    QFETCH(bool, subkeyId);

    QString id;
    QStringList fingerprints;
    QVERIFY(generateKey(&id, &fingerprints));
    if (publicOnly)
        QVERIFY(QFile::remove(m_home->path() + QStringLiteral("/.rnp/secring.kbx")));
    const QString collection = subkeyId ? fingerprints.at(1).right(16)
        : publicOnly ? id : QStringLiteral("0123456789ABCDEF");

    Plugin plugin;
    Crypto::Key keyTemplate;
    keyTemplate.setIdentifier(Crypto::Key::Identifier(QStringLiteral("new"), collection, QString()));
    Crypto::Key key;
    QCOMPARE(plugin.generateAndStoreKey(keyTemplate, rsaParameters(3072, QVariantMap()),
                                        Crypto::KeyDerivationParameters(),
                                        QVariantMap(), &key).errorCode(),
             Crypto::Result::InvalidKeyIdentifier);
    QCOMPARE(savedFingerprints(QStringLiteral("pubring.kbx"), RNP_LOAD_SAVE_PUBLIC_KEYS),
             fingerprints);
}

void tst_Rnp::subkeyOfProtectedKey_data()
{
    QTest::addColumn<QByteArray>("protection");
    QTest::addColumn<QByteArray>("passphrase");
    QTest::addColumn<bool>("made");
    QTest::addColumn<bool>("v6");

    QTest::newRow("right passphrase") << QByteArray("synthetic-primary")
                                      << QByteArray("synthetic-primary") << true << false;
    QTest::newRow("wrong passphrase") << QByteArray("synthetic-primary")
                                      << QByteArray("synthetic-wrong") << false << false;
    QTest::newRow("empty passphrase") << QByteArray("") << QByteArray("") << true << false;
    QTest::newRow("version 6") << QByteArray("synthetic-primary")
                               << QByteArray("synthetic-primary") << true << true;
}

// A subkey of a protected key is protected with its passphrase and
// locked, and the primary key is locked again. A wrong passphrase
// leaves the keyrings and their files as they were.
void tst_Rnp::subkeyOfProtectedKey()
{
    QFETCH(QByteArray, protection);
    QFETCH(QByteArray, passphrase);
    QFETCH(bool, made);
    QFETCH(bool, v6);

    QString id;
    QStringList fingerprints;
    QVERIFY(generateKey(&id, &fingerprints, protection.constData(), v6));

    Plugin plugin;
    QVERIFY(plugin.m_rnp.secretKeyring().isValid());
    Rnp::Key primary = plugin.m_rnp.publicKeyring().key(id);
    QVERIFY(primary.isProtected());
    const QString fp = plugin.m_rnp.generateSubkey(primary, 0, -1, passphrase);
    bool locked = false;
    QCOMPARE(rnp_key_is_locked(primary, &locked), rnp_result_t(RNP_SUCCESS));
    QVERIFY(locked);
    if (!made) {
        QVERIFY(fp.isEmpty());
        QCOMPARE(plugin.m_rnp.publicKeyring().key(id).fingerprints(), fingerprints);
        QCOMPARE(savedFingerprints(QStringLiteral("pubring.kbx"), RNP_LOAD_SAVE_PUBLIC_KEYS),
                 fingerprints);
        QCOMPARE(savedFingerprints(QStringLiteral("secring.kbx"), RNP_LOAD_SAVE_SECRET_KEYS),
                 fingerprints);
        return;
    }
    QVERIFY(!fp.isEmpty());
    Rnp::Key sub = plugin.m_rnp.publicKeyring().fromFingerprint(fp);
    QVERIFY(sub.isProtected());
    locked = false;
    QCOMPARE(rnp_key_is_locked(sub, &locked), rnp_result_t(RNP_SUCCESS));
    QVERIFY(locked);
    fingerprints << fp;
    QCOMPARE(savedFingerprints(QStringLiteral("pubring.kbx"), RNP_LOAD_SAVE_PUBLIC_KEYS),
             fingerprints);
    QCOMPARE(savedFingerprints(QStringLiteral("secring.kbx"), RNP_LOAD_SAVE_SECRET_KEYS),
             fingerprints);

    // As saved: protected, and unlocked by the passphrase.
    rnp_ffi_t ffi = nullptr;
    rnp_input_t in = nullptr;
    rnp_key_handle_t saved = nullptr;
    const QByteArray path = (m_home->path() + QStringLiteral("/.rnp/secring.kbx")).toLocal8Bit();
    QCOMPARE(rnp_ffi_create(&ffi, RNP_KEYSTORE_KBX, RNP_KEYSTORE_KBX), rnp_result_t(RNP_SUCCESS));
    bool prot = false;
    const bool loaded = rnp_input_from_path(&in, path.constData()) == RNP_SUCCESS
        && rnp_load_keys(ffi, RNP_KEYSTORE_KBX, in, RNP_LOAD_SAVE_SECRET_KEYS) == RNP_SUCCESS
        && rnp_locate_key(ffi, "fingerprint", fp.toLatin1().constData(), &saved) == RNP_SUCCESS
        && saved && rnp_key_is_protected(saved, &prot) == RNP_SUCCESS;
    const bool unlocked = loaded && rnp_key_unlock(saved, passphrase.constData()) == RNP_SUCCESS;
    rnp_key_handle_destroy(saved);
    rnp_input_destroy(in);
    rnp_ffi_destroy(ffi);
    QVERIFY(loaded);
    QVERIFY(prot);
    QVERIFY(unlocked);
}

// A key of version 4 and one of version 6 in the same keyring files are
// both used.
void tst_Rnp::versionsSideBySide()
{
    QString id;
    QStringList fingerprints;
    const QByteArray v4 = exportedKey(RNP_KEY_EXPORT_SECRET, &id, &fingerprints);
    QVERIFY(!v4.isEmpty());
    QStringList primaries;
    {
        Plugin plugin;
        Crypto::Key key;
        QCOMPARE(plugin.importAndStoreKey(v4, Crypto::Key(), QByteArray(), QVariantMap(),
                                          &key).code(),
                 Crypto::Result::Succeeded);
        primaries << key.name();
        QCOMPARE(plugin.generateAndStoreKey(importTemplate(),
                                            customParameters({{"name", "Test"},
                                                              {"email", "test@example.invalid"},
                                                              {"emptyPassphrase", true}}),
                                            Crypto::KeyDerivationParameters(),
                                            QVariantMap(), &key).code(),
                 Crypto::Result::Succeeded);
        primaries << key.name();
    }

    Plugin plugin;
    QVERIFY(plugin.m_rnp.secretKeyring().isValid());
    QCOMPARE(version(plugin.m_rnp.publicKeyring().fromFingerprint(primaries.at(0))), 4u);
    QCOMPARE(version(plugin.m_rnp.publicKeyring().fromFingerprint(primaries.at(1))), 6u);
    const QByteArray data("side by side");
    for (const QString &fp : primaries) {
        Rnp::Key keys[2];
        keys[0] = plugin.m_rnp.publicKeyring().fromFingerprint(fp);
        const QList<Rnp::Signature> signatures
            = plugin.m_rnp.verify(data, plugin.m_rnp.sign(data, keys, false));
        QCOMPARE(signatures.size(), 1);
        QCOMPARE(int(signatures.at(0).status), int(Rnp::Signature::VALID));
        QCOMPARE(signatures.at(0).fingerprint, fp);
        Rnp::Key none[1];
        QCOMPARE(plugin.m_rnp.decrypt(plugin.m_rnp.encrypt(data, keys, none, false)), data);
    }
}

void tst_Rnp::generationNotSaved_data()
{
    QTest::addColumn<bool>("subkey");
    QTest::addColumn<bool>("publicSaved");

    QTest::newRow("new key") << false << false;
    QTest::newRow("subkey") << true << false;
    QTest::newRow("new key, public keyring saved") << false << true;
    QTest::newRow("subkey, public keyring saved") << true << true;
}

// A key that cannot be saved is not kept: on a file size limit neither
// keyring is written; with a directory that is not empty in place of the
// secret keyring, the public keyring is written and then rewritten without
// the key.
void tst_Rnp::generationNotSaved()
{
    QFETCH(bool, subkey);
    QFETCH(bool, publicSaved);

    QString id;
    QStringList fingerprints;
    QVERIFY(generateKey(&id, &fingerprints));

    Crypto::Key keyTemplate = importTemplate();
    if (subkey)
        keyTemplate.setIdentifier(Crypto::Key::Identifier(QStringLiteral("new"), id, QString()));
    // Restores the limit and the signal handler on every return.
    struct Limit {
        struct rlimit saved;
        bool valid;
        void (*handler)(int);
        Limit() : valid(getrlimit(RLIMIT_FSIZE, &saved) == 0), handler(signal(SIGXFSZ, SIG_IGN)) {}
        ~Limit() { if (valid) setrlimit(RLIMIT_FSIZE, &saved); signal(SIGXFSZ, handler); }
    };
    Crypto::Result result;
    QStringList kept;
    {
        Limit limit;
        QVERIFY(limit.valid);
        Plugin plugin;
        QVERIFY(plugin.m_rnp.publicKeyring().isValid());
        QVERIFY(plugin.m_rnp.secretKeyring().isValid());
        const QString secring = m_home->path() + QStringLiteral("/.rnp/secring.kbx");
        if (publicSaved) {
            QVERIFY(QFile::remove(secring));
            QVERIFY(QDir().mkpath(secring + QStringLiteral("/occupied")));
        } else {
            struct rlimit low = limit.saved;
            low.rlim_cur = 256;
            QCOMPARE(setrlimit(RLIMIT_FSIZE, &low), 0);
        }
        Crypto::Key key;
        result = plugin.generateAndStoreKey(keyTemplate,
                                            customParameters({{"name", "Test"},
                                                              {"email", "test@example.invalid"},
                                                              {"emptyPassphrase", true}}),
                                            Crypto::KeyDerivationParameters(),
                                            QVariantMap(), &key);
        kept = plugin.m_rnp.publicKeyring().key(id).fingerprints();
        kept.prepend(plugin.m_rnp.publicKeyring().keyids().join(QLatin1Char(',')));
        if (publicSaved)
            QVERIFY(QDir(secring).removeRecursively());
    }

    QCOMPARE(result.code(), Crypto::Result::Failed);
    QCOMPARE(result.errorCode(), Crypto::Result::CryptoPluginKeyGenerationError);
    QCOMPARE(kept, QStringList() << id << fingerprints);
    QCOMPARE(savedFingerprints(QStringLiteral("pubring.kbx"), RNP_LOAD_SAVE_PUBLIC_KEYS),
             fingerprints);
    if (publicSaved)
        QVERIFY(!QFile::exists(m_home->path() + QStringLiteral("/.rnp/secring.kbx")));
    else
        QCOMPARE(savedFingerprints(QStringLiteral("secring.kbx"), RNP_LOAD_SAVE_SECRET_KEYS),
                 fingerprints);
}

void tst_Rnp::notStoredRefused_data()
{
    QTest::addColumn<bool>("import");
    QTest::addColumn<Crypto::Key>("keyTemplate");

    QTest::newRow("generateKey") << false << importTemplate();
    QTest::newRow("generateKey without collection") << false << Crypto::Key();
    QTest::newRow("importKey") << true << Crypto::Key();
}

// Keys that are not stored are refused: no key is returned or kept.
void tst_Rnp::notStoredRefused()
{
    QFETCH(bool, import);
    QFETCH(Crypto::Key, keyTemplate);

    QString id;
    QStringList stored;
    QVERIFY(generateKey(&id, &stored));
    QString importedId;
    QStringList imported;
    const QByteArray data = exportedKey(RNP_KEY_EXPORT_SECRET, &importedId, &imported);
    QVERIFY(!data.isEmpty());
    const QString tmp = m_home->path() + QStringLiteral("/tmp");
    QVERIFY(QDir().mkpath(tmp));
    const QByteArray oldTmp = qgetenv("TMPDIR");
    qputenv("TMPDIR", tmp.toLocal8Bit());
    const QStringList home = QDir(m_home->path() + QStringLiteral("/.rnp")).entryList();

    Plugin plugin;
    const Crypto::Key untouched(QStringLiteral("untouched"), QStringLiteral("output"),
                                plugin.name());
    Crypto::Key key(untouched);
    Crypto::Result result;
    if (import) {
        result = plugin.importKey(data, QByteArray(), QVariantMap(), &key);
    } else {
        result = plugin.generateKey(keyTemplate, rsaParameters(2048, {{"name", "Test"}}),
                                    Crypto::KeyDerivationParameters(), QVariantMap(), &key);
    }
    if (oldTmp.isNull())
        qunsetenv("TMPDIR");
    else
        qputenv("TMPDIR", oldTmp);
    QVERIFY(QDir(tmp).entryList(QDir::NoDotAndDotDot | QDir::AllEntries).isEmpty());
    QCOMPARE(result.code(), Crypto::Result::Failed);
    QCOMPARE(result.errorCode(), Crypto::Result::OperationNotSupportedError);
    QCOMPARE(result.errorMessage(),
             QStringLiteral("The RNP plugin cannot return keys; keys must be stored in the RNP plugin."));
    QCOMPARE(key, untouched);
    QCOMPARE(QDir(m_home->path() + QStringLiteral("/.rnp")).entryList(), home);

    QVector<Crypto::Key::Identifier> identifiers;
    QCOMPARE(plugin.storedKeyIdentifiers(QString(), QVariantMap(), &identifiers).code(),
             Crypto::Result::Succeeded);
    QStringList names;
    for (const Crypto::Key::Identifier &identifier : identifiers)
        names << identifier.name();
    names.sort();
    QStringList expected = stored;
    expected.sort();
    QCOMPARE(names, expected);
    QStringList pub = savedFingerprints(QStringLiteral("pubring.kbx"), RNP_LOAD_SAVE_PUBLIC_KEYS);
    pub.sort();
    QCOMPARE(pub, expected);
    QStringList sec = savedFingerprints(QStringLiteral("secring.kbx"), RNP_LOAD_SAVE_SECRET_KEYS);
    sec.sort();
    QCOMPARE(sec, expected);
}

QTEST_GUILESS_MAIN(tst_Rnp)
#include "tst_rnp.moc"
