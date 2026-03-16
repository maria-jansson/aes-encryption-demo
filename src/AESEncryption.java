import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;

/**
 * A simple encryption app using AES.
 */
public class AESEncryption {

  /**
   * Main method demonstrating AES encryption and decryption.
   * Generates a secret key, encrypts a message, decrypts it, and verifies the result.
   *
   * @param args command line arguments (not used)
   * @throws Exception if encryption, decryption, or key generation fails
   */
  public static void main(String[] args) throws Exception {
    try {
      System.out.println("=== AES Encryption Demo ===");
      String originalMessage = "Introduction to Computer Security";
      System.out.println("Original message: " + originalMessage);

      SecretKey secretKey = generateKey();
      System.out.println(
          "Secret key generated (Base64): "
              + Base64.getEncoder().encodeToString(secretKey.getEncoded()));

      String encryptedMessage = encryptString(secretKey, originalMessage);
      System.out.println("\nMessage encrypted successfully.");
      System.out.println("Encrypted message (Base64): " + encryptedMessage);

      String decryptedMessage = decryptString(secretKey, encryptedMessage);
      System.out.println("\nMessage decrypted successfully.");
      System.out.println("Decrypted message: " + decryptedMessage);

      System.out.println("\n=== Verification ===");
      if (originalMessage.equals(decryptedMessage)) {
        System.out.println("SUCCESS - Messages are identical!");
      } else {
        System.out.println("FAILED - Messages do not match!");
      }
    } catch (Exception e) {
      System.err.println("Error occurred: " + e.getMessage());
    }
  }

  /**
   * Generates a 128-bit AES secret key for encryption and decryption.
   *
   * @return a SecretKey object containing the generated AES key
   * @throws Exception if the AES algorithm is not available
   */
  public static SecretKey generateKey() throws Exception {
    KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
    keyGenerator.init(128);
    return keyGenerator.generateKey();
  }

  /**
   * Encrypts a plaintext string using AES encryption in CBC mode.
   * A random Initialization Vector (IV) is generated and prepended to the encrypted data.
   *
   * @param secretKey the AES key used for encryption
   * @param text the plaintext message to encrypt
   * @return the encrypted message as a Base64-encoded string (includes IV)
   * @throws Exception if encryption fails
   */
  public static String encryptString(SecretKey secretKey, String text) throws Exception {
    // Create initialization vector (iv)
    byte[] iv = new byte[16];
    SecureRandom random = new SecureRandom();
    random.nextBytes(iv);

    // Initialize cipher for AES encryption in CBC mode with PKCS5 padding
    Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
    cipher.init(Cipher.ENCRYPT_MODE, secretKey, new IvParameterSpec(iv));

    // Convert message to bytes and encrypt
    byte[] textBytes = text.getBytes(StandardCharsets.UTF_8);
    byte[] encryptedBytes = cipher.doFinal(textBytes);
    int size = iv.length + encryptedBytes.length;
    byte[] encryptedData = new byte[size];

    // Combine iv and encrypted message in a single array
    System.arraycopy(iv, 0, encryptedData, 0, 16);
    System.arraycopy(encryptedBytes, 0, encryptedData, 16, encryptedBytes.length);

    // Return encrypted data (iv + message) as a String
    return Base64.getEncoder().encodeToString(encryptedData);
  }

  /**
   * Decrypts an AES-encrypted string that was encrypted using the encryptString method.
   * Extracts the IV from the beginning of the encrypted data and uses it for decryption.
   *
   * @param secretKey the AES key used for decryption (must match encryption key)
   * @param encryptedString the Base64-encoded encrypted message (includes IV)
   * @return the decrypted plaintext message
   * @throws Exception if decryption fails or data is corrupted
   */
  public static String decryptString(SecretKey secretKey, String encryptedString) throws Exception {
    // Convert the encrypted data from String to byte
    byte[] encryptedData = Base64.getDecoder().decode(encryptedString);

    // Extract the iv from the encrypted data
    byte[] iv = new byte[16];
    System.arraycopy(encryptedData, 0, iv, 0, 16);

    // Extract the message from the encrypted data
    int size = encryptedData.length - iv.length;
    byte[] encryptedBytes = new byte[size];
    System.arraycopy(encryptedData, 16, encryptedBytes, 0, size);

    // Decrypt the message using the same secret key and iv used when encrypting it
    Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
    cipher.init(Cipher.DECRYPT_MODE, secretKey, new IvParameterSpec(iv));
    byte[] textBytes = cipher.doFinal(encryptedBytes);

    // Return the decrypted message as a String
    return new String(textBytes, StandardCharsets.UTF_8);
  }

}
