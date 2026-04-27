import base64
import hashlib
import sqlite3
import os
import time
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet


def initDb():
    
    conn = sqlite3.connect('securechat.db')
    cursor = conn.cursor()

    cursor.execute(''' Create table if not exists users (username TEXT PRIMARY KEY , hashedPassword TEXT, PK BLOB)''')
    cursor.execute(''' Create table if not exists messages(sender TEXT, reciever TEXT, EncryptMsg BLOB, timeStamp Real)''')

    conn.commit()
    print("Database initialization has been completed successfully")
    conn.close()

def storeUser(username, hashedPassword, PK):
    conn = sqlite3.connect('securechat.db')
    cursor = conn.cursor()

    cursor.execute("INSERT INTO users VALUES (?,?,?)", (username, hashedPassword, PK))

    conn.commit()
    print("User has been stored successfully in the database")
    conn.close()

def getUser(username):
    conn = sqlite3.connect('securechat.db')
    cursor = conn.cursor()
    cursor.execute("Select * from users where username = ?", (username,))
    user = cursor.fetchone()
    conn.close()
    return user

def storeMsg(sender, reciver, EncryptMsg, timeStamp):
    conn = sqlite3.connect('securechat.db')
    cursor = conn.cursor()

    cursor.execute("INSERT INTO messages VALUES (?,?,?,?)", (sender, reciver, EncryptMsg, timeStamp))

    conn.commit()
    print("Message has been stored successfully in the database")
    conn.close()

def getMsg(reciver):
    conn = sqlite3.connect('securechat.db')
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM messages WHERE reciever = ?", (reciver,))
    messages = cursor.fetchall()
    conn.close()
    return messages

PARA = dh.generate_parameters(generator=2, key_size=2048)

class Crypto:

  @staticmethod
  def hash(password):
   return hashlib.sha256(password.encode()).hexdigest()
    
  @staticmethod
  def generateKeyPair():
        privateKey = PARA.generate_private_key()
        pk = privateKey.public_key()
        pem_public = pk.public_bytes(encoding=serialization.Encoding.PEM,format=serialization.PublicFormat.SubjectPublicKeyInfo)
        pem_private = privateKey.private_bytes( encoding=serialization.Encoding.PEM,format=serialization.PrivateFormat.PKCS8,encryption_algorithm=serialization.NoEncryption())
        return privateKey, pk, pem_public, pem_private

  @staticmethod
  def generateSharedKey(privatekey_pem,pk_pem):
     privatekey = serialization.load_pem_private_key(privatekey_pem, password=None)
     pk = serialization.load_pem_public_key(pk_pem)
     sharedkey = privatekey.exchange(pk)
     derivedKey = HKDF(algorithm = hashes.SHA256(), length=32, salt=None, info=b'handshake data').derive(sharedkey)
     return base64.urlsafe_b64encode(derivedKey)

  @staticmethod
  def encryptMsg(sharedKey, msg):
     f = Fernet(sharedKey)
     return f.encrypt(msg.encode())

  @staticmethod
  def decryptMsg(sharedKey, encryptedMsg):
    f = Fernet(sharedKey)
    return f.decrypt(encryptedMsg).decode()

def registerUser():
    username = input("Enter Your Username: ")
    password = input("Enter your password: ")

    existingUser = getUser(username)
    if existingUser is not None:
        print("Username already exists.")
        return
    
    hashedpassword = Crypto.hash(password)
    privObj, pubObj, pem_public, pem_private = Crypto.generateKeyPair()

    storeUser(username,hashedpassword,pem_public)

    os.makedirs("keys", exist_ok=True)
    with open(f"keys/{username}Private.key", "wb")as f:
        f.write(pem_private)

        print ("Registiration is succesfully completed")

def loginUser():
    username = input("Enter Your Username: ")
    password = input("Enter your password: ")

    user = getUser(username)
    if user is None:
        print("Username does not exist.")
        return

    if Crypto.hash(password) == user[1]:
        print("Login successful.")
        chatMenu(username)
    else:
        print("Incorrect password.")

def chatMenu(username):
    while True:
        print("\n1. start chatting")
        print("2. Logout")
        choice = input("Enter your choice: ")

        if choice == "1":
            startchatsession(username)
        elif choice == "2":
            print("Logged out successfully.")
            break
        else:
            print("Invalid choice. Please try again.")

def startchatsession(sender):
    recieverUsername = input("Enter the username of the person you want to chat with: ")
    reciever = getUser(recieverUsername)
    if reciever is None:
        print("Reciever does not exist.")
        return
    
    recieverPK = reciever[2]

    try:
        with open(f"keys/{sender}Private.key", "rb") as f:
            senderPrivateKey = f.read()
    except FileNotFoundError:
        print("Private key not found for the sender.")
        return

    sharedKey = Crypto.generateSharedKey(senderPrivateKey, recieverPK)
    print("Shared key has been generated successfully.")
    messagingloop(sender, recieverUsername, sharedKey)

def messagingloop(sender, reciever, sharedKey):
    while True:
        print("\n1. Send a message")
        print("2. Receive messages")
        print("3. Exit chat")
        choice = input("Enter your choice: ")

        if choice == "1":
            msg = input("Enter Your message: ")
            encryptedMsg = Crypto.encryptMsg(sharedKey, msg)
            timeStamp = time.time()
            storeMsg(sender, reciever, encryptedMsg, timeStamp)
            print("Message has been sent successfully.")

        elif choice == "2":
            msgs= getMsg(sender)

            if not msgs:
                print("No messages found.")
            
            for msg in msgs:
                msgSender = msg[0]
                encryptedMsg = msg[2]
                rawTimeStamp = msg[3]

                ReadableTime = time.strftime('%H:%M:%S', time.localtime(rawTimeStamp))

                try:
                    decryptedMsg = Crypto.decryptMsg(sharedKey, encryptedMsg)
                    print(f"Message from [{ReadableTime}] Message From {msgSender}: {decryptedMsg}")
                except Exception:
                    pass

        elif choice == "3":
            print("Exiting chat session.")
            break
        else:
            print("Invalid choice. Please try again.")
           
        
    
if __name__ == "__main__":
        initDb()
        while True:
            print("\n1. Register")
            print("2. Login")
            print("3. Exit")
            choice = input("Enter your choice: ")
    
            if choice == "1":
                registerUser()
            elif choice == "2":
                loginUser()
            elif choice == "3":
                print("Exiting the application.")
                break
            else:
                print("Invalid choice. Please try again.")
