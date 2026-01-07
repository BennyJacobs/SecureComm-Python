import random

LENGTH_FIELD_SIZE = 3
PORT = 8820

DIFFIE_HELLMAN_P = 32771
DIFFIE_HELLMAN_G = 2

binary_mapping = {
    "0000": "1100",  # 0 -> C
    "0001": "1001",  # 1 -> 9
    "0010": "1111",  # 2 -> F
    "0011": "0110",  # 3 -> 6
    "0100": "1011",  # 4 -> B
    "0101": "1110",  # 5 -> E
    "0110": "0010",  # 6 -> 2
    "0111": "1010",  # 7 -> A
    "1000": "0000",  # 8 -> 0
    "1001": "0100",  # 9 -> 4
    "1010": "0111",  # A -> 7
    "1011": "0101",  # B -> 5
    "1100": "1101",  # C -> D
    "1101": "0011",  # D -> 3
    "1110": "1000",  # E -> 8
    "1111": "0001"   # F -> 1
}

def diffie_hellman(socket):
    """Perform Diffie-Hellman key exchange over a socket."""
    # Step 1: Generate a private key
    private_key = diffie_hellman_choose_private_key()

    # Step 2: Compute the corresponding public key
    public_key = diffie_hellman_calc_public_key(private_key)

    # Step 3: Send the public key to the other party
    socket.send(create_msg(public_key).encode())

    # Step 4: Receive the client's public key and ensure the message is valid
    flag, other_public_key = get_msg(socket)
    if not flag:
        raise ConnectionError("Failed to read data from the socket. Connection may be closed.")

    # Step 5: Calculate the shared secret using the received public key
    return diffie_hellman_calc_shared_secret(int(other_public_key), private_key)


def diffie_hellman_choose_private_key():
    """Chooses a random private key for Diffie-Hellman key exchange."""
    return random.randint(0, pow(2, 16) - 1)


def diffie_hellman_calc_public_key(private_key):
    """Calculates the public key in the Diffie-Hellman key exchange protocol."""
    return pow(DIFFIE_HELLMAN_G, private_key, DIFFIE_HELLMAN_P)


def diffie_hellman_calc_shared_secret(other_side_public, my_private):
    """Calculates the shared secret in the Diffie-Hellman key exchange protocol."""
    return pow(other_side_public, my_private, DIFFIE_HELLMAN_P)


def RSA(RSA_public_key, socket, p, q):
    """Perform RSA key exchange over a socket."""
    # Step 1: Validate the RSA public key, and calculate matching private key
    RSA_private_key = get_RSA_private_key(RSA_public_key, p, q) if check_RSA_public_key(RSA_public_key, p, q) else ''
    if not RSA_private_key:
        print("Failed to create an RSA private key.")
        exit()

    # Step 2: Exchange totient values
    totient = p * q
    socket.send(create_msg(totient).encode())
    flag, other_side_totient = get_msg(socket)
    if not flag:
        raise ConnectionError("Failed to read data from the socket. Connection may be closed.")

    # Step 3: Exchange RSA public keys
    socket.send(create_msg(RSA_public_key).encode())
    flag, client_rsa_public_key = get_msg(socket)
    if not flag:
        raise ConnectionError("Failed to read data from the socket. Connection may be closed.")

    return RSA_private_key, client_rsa_public_key, int(other_side_totient)


def check_RSA_public_key(rsa_public_key, p, q):
    """Check that the selected RSA public key is valid"""
    # Step 1: Calculate the totient of the RSA modulus
    totient = (p-1)*(q-1)

    # Step 2:  Returns True if the public key satisfies all conditions
    return (
            is_prime(rsa_public_key) and  # Check if the public key is prime
            rsa_public_key < totient and  # Ensure the public key is smaller than the totient
            totient % rsa_public_key != 0  # Ensure the public key does not divide the totient
    )


def is_prime(n):
    """Check if a number is prime."""
    return n > 1 and all(n % i for i in range(2, int(n**0.5) + 1))


def get_RSA_private_key(public_key, p, q):
    """Calculate the RSA private key corresponding to the given public key."""

    possible_keys = []

    # Step 1: Iterate through potential private keys in the range 2 to (p-1)*(q-1)
    for i in range(2, (p-1)*(q-1)):
        if (i * public_key) % ((p-1)*(q-1)) == 1:
            possible_keys.append(i)

    # Step 2: Randomly select one valid private key from the possible ones
    RSA_private_key = random.choice(possible_keys)
    return RSA_private_key


def create_encrypted_message(input, RSA_private_key, diffie_hellman_key, totient):
    """Creates an encrypted message with a MAC (Message Authentication Code) using RSA and symmetric encryption."""

    # Step 1: Pad the input to ensure its length is a multiple of 4
    if len(input) % 4 != 0:
        input = pad_to_multiple_of_four(input)

    # Step 2: Calculate the hash of the padded input
    hashed_message = calc_hash(input)

    # Step 3: Generate the RSA signature for the hash
    signature = calc_signature(hashed_message, RSA_private_key, totient)

    # Step 4: Initialize the encrypted message as an empty string
    encrypted_message = ''

    # Step 5: Determine the number of 4-character blocks in the input
    blocks = len(input) / 4

    # Step 6: Encrypt each 4-character block using symmetric encryption
    for i in range(0, int(blocks)):  # Iterate over the blocks
        block = input[i * 4:i * 4 + 4]  # Extract the current 4-character block
        encrypted_block = symmetric_encryption(block, diffie_hellman_key)  # Encrypt the block
        encrypted_message += encrypted_block  # Append the encrypted block to the message

    # Step 7: Return the encrypted message and the RSA signature
    return encrypted_message, signature


def pad_to_multiple_of_four(s):
    """Pad the string `s` with null characters ('\0') to make its length a multiple of 4."""
    return s + '\0' * ((4 - len(s) % 4) % 4)


def calc_hash(message):
    """Generate a 16-bit hash value from the input message"""
    hash_value = 0x1234  # Start with an arbitrary non-zero initial hash value

    # Iterate through each character in the message
    for i, char in enumerate(message):
        # Apply XOR and bit shifting based on character position to mix its ASCII value
        hash_value ^= (ord(char) << (i % 8))  # Shift the character's ASCII value based on its position
        # Perform a combination of multiplication and addition with the character's ASCII value
        hash_value = ((hash_value * 31) + ord(char)) & 0xFFFF  # Multiply and combine with the ord value
        # Rotate the bits to spread out the influence of each character
        hash_value = (hash_value << 5) | (hash_value >> 11)  # Rotate bits for more diffusion

    # Ensure the result is truncated to a 16-bit value
    return hash_value & 0xFFFF


def calc_signature(hash, rsa_private_key, totient):
    """Calculates a digital signature using the RSA algorithm."""
    return pow(hash, rsa_private_key, totient)


def symmetric_encryption(user_input, key):
    """Encrypts a user input string using a symmetric encryption algorithm."""
    # Step 1: Convert the user input into a binary string
    binary_data = string_to_binary(user_input)

    # Step 2: Convert the integer key into a binary string, ensure it's at least 16 bits,
    # and repeat it twice to match the data length
    key = str(bin(key)[2:]).zfill(16) * 2

    # Step 3: Perform XOR encryption on the binary data using the binary key
    encrypted_message = xor_encryption(binary_data, key)

    # Step 4: Apply the shift_and_map transformation to further obfuscate the message
    encrypted_message = shift_and_map(encrypted_message)

    # Step 5: Perform XOR encryption again with the same key for an additional encryption layer
    encrypted_message = xor_encryption(encrypted_message, key)

    # Step 6: Return the final encrypted message
    return encrypted_message


def string_to_binary(string):
    """Converts a string into its binary representation."""
    # Convert each character in the string to its ASCII value using `ord`,
    # then convert the ASCII value to an 8-bit binary string using `bin` and `zfill`.
    return ''.join(bin(ord(char))[2:].zfill(8) for char in string)


def xor_encryption(data, key):
    """Performs XOR encryption on two binary strings of equal length."""
    return ''.join('0' if data[i] == key[i] else '1' for i in range(len(data)))


def shift_and_map(binary_message):
    """Function to perform a shift and binary mapping"""
    # Step 1: Split the binary message into blocks of 4 bits each
    blocks = [binary_message[i:i + 4] for i in range(0, len(binary_message), 4)]

    # Step 2: Map each 4-bit block to its corresponding character using the binary_mapping dictionary
    mapped_message = ''.join(binary_mapping[block] for block in blocks)

    # Step 3: Perform a circular shift: move the last 8 characters to the front
    shifted_message = mapped_message[-8:] + mapped_message[:-8]

    # Step 4: Return the final shifted and mapped message
    return shifted_message


def get_decrypted_message(diffie_hellman_key, rsa_public_key, socket, totient):
    """Receives and decrypts a message from the client, verifies its authenticity using RSA and hash comparison."""

    # Step 1: Receive the message from the socket
    valid_message, message = get_msg(socket)

    # Check if the message was successfully received
    if not valid_message:
        print("Something went wrong with the length field")
        raise ConnectionError("Failed to read data from the socket. Connection may be closed.")

    # Step 2: Separate the encrypted message and the signature (MAC)
    encrypted_message, signature = separate_message(message)

    # Step 3: Decrypt the encrypted message using the shared Diffie-Hellman key
    decrypted_message = ''
    for i in range(0, int(len(encrypted_message) / 32)):  # Process the message in 32-bit chunks
        decrypted_message += symmetric_decryption(encrypted_message[i * 32:i * 32 + 32], diffie_hellman_key)

    # Step 4: Convert the decrypted binary data back to characters (8 bits per character)
    decrypted_message = ''.join(
        chr(int(decrypted_message[i:i + 8], 2)) for i in range(0, len(decrypted_message), 8))

    # Step 5: Calculate the hash of the decrypted message
    my_hashed_message = calc_hash(decrypted_message)

    # Step 6: Use the RSA public key to decrypt the signature and get the original hash
    hashed_message = calc_signature(int(signature), int(rsa_public_key), totient)

    # Step 7: Compare the calculated hash with the decrypted hash to verify authenticity
    flag = False
    if my_hashed_message == hashed_message:
        flag = True  # Message is authentic

    # step 8: Return the decrypted message and the authenticity flag
    return decrypted_message, flag


def separate_message(message):
    """Separates an incoming message into its encrypted message and signature components."""
    # Step 1: Extract the length of the encrypted message from the first 3 characters
    encrypted_message_length = int(message[:3])

    # Step 2: Extract the encrypted message using its length
    encrypted_message = message[3:encrypted_message_length + 3]

    # Step 3: Extract the length of the signature from the next 3 characters
    signature_length_start = encrypted_message_length + 3
    signature_length = int(message[signature_length_start:signature_length_start + 3])

    # Step 4: Extract the signature using its length
    signature_start = signature_length_start + 3
    signature = message[signature_start:signature_start + signature_length]

    # Step 5: Return the encrypted message and the signature
    return encrypted_message, signature


def symmetric_decryption(user_input, key):
    """Decrypts an encrypted message using a symmetric decryption algorithm."""
    # Step 1: Convert the integer key into a binary string, ensure it's at least 16 bits,
    # and repeat it twice to match the data length
    key = str(bin(key)[2:]).zfill(16) * 2

    # Step 2: Perform XOR decryption on the encrypted input using the binary key
    decrypted_message = xor_encryption(user_input, key)

    # Step 3: Reverse the shift_and_map transformation to retrieve the original binary message
    decrypted_message = reverse_shift_and_map(decrypted_message)

    # Step 4: Perform XOR decryption again with the same key to complete the decryption
    decrypted_message = xor_encryption(decrypted_message, key)

    # Step 5: Return the final decrypted binary message
    return decrypted_message


def reverse_shift_and_map(shifted_message):
    """Reverses the process of shift_and_map"""
    # Step 1: Reverse the shift operation by moving the first 8 characters to the end
    unshifted_message = shifted_message[8:] + shifted_message[:8]

    # Step 2: Create a reverse mapping dictionary from the original binary_mapping
    reverse_mapping = {v: k for k, v in binary_mapping.items()}

    # Step 3: Split the unshifted message into blocks of 4 characters each
    blocks = [unshifted_message[i:i + 4] for i in range(0, len(unshifted_message), 4)]

    # Step 4: Map each block back to its binary representation using the reverse mapping
    binary_message = ''.join(reverse_mapping[block] for block in blocks)

    # Step 5: Return the reconstructed binary message
    return binary_message


def send_message(encrypted_message, signature, socket):
    """Sends an encrypted message along with its signature over a socket connection."""
    # Step 1: Create a message string for the encrypted message
    msg = create_msg(encrypted_message)

    # Step 2: Append the signature (converted to a message format) to the message
    msg += create_msg(signature)

    # Step 3: Wrap the entire message in another message format (e.g., for framing)
    msg = create_msg(msg)

    # Step 4: Send the final encoded message through the socket
    socket.send(msg.encode())


def create_msg(data):
    """Creates a message format with a length prefix followed by the data."""
    # Step 1: Calculate the length of the data (as a string)
    length = str(len(str(data)))

    # Step 2: Pad the length with leading zeros to ensure it fits the expected size
    length_field = length.zfill(LENGTH_FIELD_SIZE)

    # Step 3: Combine the length prefix with the original data
    # This creates a message where the first part is the length of the message (in characters),
    # followed by the data itself.
    return length_field + str(data)


def get_msg(my_socket):
    """Receive a message from the socket with length-prefixed protocol."""
    try:
        # Step 1: Receive the length of the message (first LENGTH_FIELD_SIZE bytes)
        length = int(my_socket.recv(LENGTH_FIELD_SIZE).decode())

        # Step 2: Receive the actual message content based on the decoded length
        msg = my_socket.recv(length).decode()

        # Return True indicating successful message reception, along with the message
        return True, msg

    except:
        # If the connection is reset, return False and an empty string
        return False, ""
