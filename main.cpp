// cd C:\a\prog\passwordManager
// rmdir /s build
// cmake -B build -S . -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake
// cmake --build build
// cd build/Debug
// main
#include <sodium.h>
#include <iostream>
#include <string>
#include <fstream>
#include <vector>
#include <cstdlib>

void encrypt_file(const std::string& input, const std::string& output, const std::string& password)
{
    std::ifstream in(input, std::ios::binary);

    std::vector<unsigned char> plaintext(
        (std::istreambuf_iterator<char>(in)),
        std::istreambuf_iterator<char>()
    );
    std::cout << "Plaintext size: " << plaintext.size() << "\n";

    unsigned char salt[crypto_pwhash_SALTBYTES];
    randombytes_buf(salt, sizeof salt);

    unsigned char key[crypto_secretbox_KEYBYTES];

    crypto_pwhash(
        key,
        sizeof key,
        password.c_str(),
        password.size(),
        salt,
        crypto_pwhash_OPSLIMIT_MODERATE,
        crypto_pwhash_MEMLIMIT_MODERATE,
        crypto_pwhash_ALG_DEFAULT
    );

    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    randombytes_buf(nonce, sizeof nonce);

    std::vector<unsigned char> ciphertext(plaintext.size() + crypto_secretbox_MACBYTES);

    crypto_secretbox_easy(
        ciphertext.data(),
        plaintext.data(),
        plaintext.size(),
        nonce,
        key
    );

    std::ofstream out(output, std::ios::binary);

    out.write((char*)salt, sizeof salt);
    out.write((char*)nonce, sizeof nonce);
    out.write((char*)ciphertext.data(), ciphertext.size());
}

bool decrypt_file(const std::string& filename, const std::string& password)
{
    std::ifstream file(filename, std::ios::binary);
    if (!file) {
        std::cout << "File not found\n";
        return false;
    }

    unsigned char salt[crypto_pwhash_SALTBYTES];
    unsigned char nonce[crypto_secretbox_NONCEBYTES];

    file.read((char*)salt, sizeof salt);
    file.read((char*)nonce, sizeof nonce);

    std::vector<unsigned char> ciphertext(
        (std::istreambuf_iterator<char>(file)),
        std::istreambuf_iterator<char>()
    );

    unsigned char key[crypto_secretbox_KEYBYTES];

    if (crypto_pwhash(
        key,
        sizeof key,
        password.c_str(),
        password.size(),
        salt,
        crypto_pwhash_OPSLIMIT_MODERATE,
        crypto_pwhash_MEMLIMIT_MODERATE,
        crypto_pwhash_ALG_DEFAULT) != 0)
    {
        std::cout << "Key generation failed\n";
        return false;
    }

    std::vector<unsigned char> plaintext(ciphertext.size() - crypto_secretbox_MACBYTES);

    if (crypto_secretbox_open_easy(
        plaintext.data(),
        ciphertext.data(),
        ciphertext.size(),
        nonce,
        key) != 0)
    {
        std::cout << "Wrong password\n";
        return false;
    }

    std::ofstream out("temp.txt");
    out.write((char*)plaintext.data(), plaintext.size());
    out.close();

    system("notepad temp.txt");

    sodium_memzero(key, sizeof key);

    return true;
}

int main(int argc, char* argv[])
{
    if (sodium_init() < 0) {
        std::cout << "libsodium failed\n";
        return 1;
    }

    if (argc < 3) {
        std::cout << "Usage:\n";
        std::cout << "  main encrypt file.txt\n";
        std::cout << "  main decrypt file.pwm\n";
        return 1;
    }

    std::string command = argv[1];
    std::string filename = argv[2];

    std::string password;
    std::cout << "Enter password: ";
    std::getline(std::cin, password);

    if (command == "encrypt") {

        std::string output = filename + ".pwm";

        encrypt_file(filename, output, password);

        std::cout << "Encrypted file created: " << output << "\n";
    }

    else if (command == "decrypt") {

        decrypt_file(filename, password);
    }

    else {
        std::cout << "Unknown command\n";
    }
}