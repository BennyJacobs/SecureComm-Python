import socket
import protocol

# RSA parameters
RSA_P = 313
RSA_Q = 317

def main():
    """Main function to establish an encrypted communication with a server"""

    # Create a TCP/IP socket
    my_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # Connect to the server on the specified port
    my_socket.connect(("127.0.0.1", protocol.PORT))

    try:
        # Perform Diffie-Hellman key exchange to get a shared secret key
        diffie_hellman_key = protocol.diffie_hellman(my_socket)

        # Perform RSA key exchange to get RSA private and public keys
        RSA_public_key = 7  # Public key for RSA encryption
        # Obtain private key, server's public key, and other-side totient value
        RSA_private_key, server_rsa_public_key, other_side_totient = protocol.RSA(RSA_public_key, my_socket, RSA_P, RSA_Q)
    except ConnectionResetError:
        # Handle socket connection reset error
        print("Socket error: Failed to send data to the socket. Connection may be closed.")
        my_socket.close()
        exit()
    except ConnectionError as e:
        # Handle general connection errors
        print(f"Socket error: {e}")
        my_socket.close()
        exit()

    # Main loop to handle user input and encrypted message exchange
    while True:
        # Get user input for the message to be sent to the server
        user_input = input("Enter command\n")

        # Encrypt the user message and create a signature using RSA and Diffie-Hellman keys
        encrypted_message, signature = protocol.create_encrypted_message(user_input, RSA_private_key, diffie_hellman_key, RSA_P * RSA_Q)

        # Try to send the encrypted message and signature to the server
        try:
            protocol.send_message(encrypted_message, signature, my_socket)
        except ConnectionResetError:
            # Handle connection reset error during sending
            print("Socket error: Failed to send data to the socket. Connection may be closed.")
            my_socket.close()
            exit()

        # Exit condition if user enters 'EXIT'
        if user_input == 'EXIT':
            break

        # Try to receive and decrypt the message from the server
        try:
            decrypted_message, flag = protocol.get_decrypted_message(diffie_hellman_key, server_rsa_public_key, my_socket, other_side_totient)
        except ConnectionError as e:
            # Handle connection errors while receiving data
            print(f"Socket error: {e}")
            my_socket.close()
            exit()

        # If the flag is set, print the decrypted server message
        if flag:
            print(f"Server sent: {decrypted_message}")

        else:
            print("Error: Invalid MAC. The message may have been tampered with or corrupted.")
            break

    # Closing connection after exiting the loop
    print("Closing\n")
    my_socket.close()

if __name__ == "__main__":
    # Run the main function when the script is executed
    main()
