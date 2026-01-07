import socket
import protocol

# RSA parameters
RSA_P = 307
RSA_Q = 311

def close_sockets(client_socket, server_socket):
    """Close the client and server sockets"""
    print("Closing\n")
    client_socket.close()
    server_socket.close()

def main():
    """Main function to set up the server and handle encrypted communication"""

    # Create a TCP/IP socket for the server
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # Bind the server to listen on all available network interfaces and the specified port
    server_socket.bind(("0.0.0.0", protocol.PORT))
    # Start listening for incoming client connections
    server_socket.listen()
    print("Server is up and running")

    # Accept a client connection
    (client_socket, client_address) = server_socket.accept()
    print("Client connected")

    try:
        # Perform Diffie-Hellman key exchange to establish a shared secret key
        diffie_hellman_key = protocol.diffie_hellman(client_socket)

        # Perform RSA key exchange
        RSA_public_key = 13  # Public key for RSA encryption
        # Obtain the private key, the client's public key, and the other side's totient
        RSA_private_key, client_rsa_public_key, other_side_totient = protocol.RSA(RSA_public_key, client_socket, RSA_P, RSA_Q)
    except ConnectionResetError:
        # Handle connection reset error during key exchange
        print("Socket error: Failed to send data to the socket. Connection may be closed.")
        close_sockets(client_socket, server_socket)
        exit()
    except ConnectionError as e:
        # Handle general connection errors
        print(f"Socket error: {e}")
        close_sockets(client_socket, server_socket)
        exit()

    # Main loop to process encrypted messages from the client
    while True:
        try:
            # Receive and decrypt the message from the client
            decrypted_message, flag = protocol.get_decrypted_message(diffie_hellman_key, client_rsa_public_key, client_socket, other_side_totient)
        except ConnectionError as e:
            # Handle connection errors while receiving data
            print(f"Socket error: {e}")
            close_sockets(client_socket, server_socket)
            exit()

        if flag:
            # Print the decrypted message from the client
            print(decrypted_message)

            # Check if the client wants to exit
            if decrypted_message == "EXIT":
                break

            # Encrypt the server's response and create a signature
            encrypted_message, signature = protocol.create_encrypted_message(decrypted_message, RSA_private_key, diffie_hellman_key, RSA_P * RSA_Q)

            # Try to send the encrypted response and signature back to the client
            try:
                protocol.send_message(encrypted_message, signature, client_socket)
            except ConnectionResetError:
                # Handle connection reset error during sending
                print("Socket error: Failed to send data to the socket. Connection may be closed.")
                close_sockets(client_socket, server_socket)
                exit()

        else:
            print("Error: Invalid MAC. The message may have been tampered with or corrupted.")
            break

    # Close sockets once the loop is complete
    close_sockets(client_socket, server_socket)

if __name__ == "__main__":
    # Run the main function when the script is executed
    main()
