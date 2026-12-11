import sys
import os
import base64
from PyQt5 import QtWidgets, QtGui, QtCore
from cryptography.fernet import Fernet
import sqlite3
from PIL import Image
import wave
import struct
import hashlib
import cv2
import numpy as np

# ---------- Authentication Layer ---------- #
class AuthManager:
    def __init__(self, db_path='auth.db'):
        self.db_path = db_path
        self._create_user_table()

    def _create_user_table(self):
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS users (
                        username TEXT PRIMARY KEY,
                        password TEXT NOT NULL
                    )''')
        conn.commit()
        conn.close()

    def register_user(self, username, password):
        try:
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            c.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password))
            conn.commit()
            conn.close()
            return True
        except sqlite3.IntegrityError:
            return False

    def login_user(self, username, password):
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username=? AND password=?", (username, password))
        result = c.fetchone()
        conn.close()
        return result is not None


# ---------- Utility Functions ---------- #
def derive_key(password):
    hashed = hashlib.sha256(password.encode()).digest()
    return base64.urlsafe_b64encode(hashed)


def encrypt_message(message, password):
    key = derive_key(password)
    fernet = Fernet(key)
    return fernet.encrypt(message.encode()).decode()


def decrypt_message(token, password):
    try:
        key = derive_key(password)
        fernet = Fernet(key)
        return fernet.decrypt(token.encode()).decode()
    except Exception:
        return None


# ---------- Main GUI Components ---------- #
class LoginWindow(QtWidgets.QWidget):
    def __init__(self, auth_manager):
        super().__init__()
        self.auth_manager = auth_manager
        self.init_ui()

    def init_ui(self):
        self.setWindowTitle('Steganography Tool - Login')
        self.setGeometry(500, 200, 300, 200)

        layout = QtWidgets.QVBoxLayout()

        self.username_input = QtWidgets.QLineEdit(self)
        self.username_input.setPlaceholderText("Username")
        self.password_input = QtWidgets.QLineEdit(self)
        self.password_input.setPlaceholderText("Password")
        self.password_input.setEchoMode(QtWidgets.QLineEdit.Password)

        login_button = QtWidgets.QPushButton("Login", self)
        register_button = QtWidgets.QPushButton("Register", self)
        self.message = QtWidgets.QLabel('')

        layout.addWidget(self.username_input)
        layout.addWidget(self.password_input)
        layout.addWidget(login_button)
        layout.addWidget(register_button)
        layout.addWidget(self.message)

        login_button.clicked.connect(self.login)
        register_button.clicked.connect(self.register)

        self.setLayout(layout)

    def login(self):
        username = self.username_input.text()
        password = self.password_input.text()
        if self.auth_manager.login_user(username, password):
            self.message.setText("Login successful!")
            self.main_window = MainApp(username)
            self.main_window.show()
            self.close()
        else:
            self.message.setText("Invalid credentials")

    def register(self):
        username = self.username_input.text()
        password = self.password_input.text()
        if self.auth_manager.register_user(username, password):
            self.message.setText("User registered successfully!")
        else:
            self.message.setText("Username already exists")


# ---------- Main Application ---------- #
class MainApp(QtWidgets.QMainWindow):
    def __init__(self, username):
        super().__init__()
        self.username = username
        self.setWindowTitle(f"Steganography Tool - {self.username}")
        self.setGeometry(300, 100, 800, 600)
        self.init_ui()

    def init_ui(self):
        tabs = QtWidgets.QTabWidget()
        tabs.addTab(self.image_tab_ui(), "Image")
        tabs.addTab(self.audio_tab_ui(), "Audio")
        tabs.addTab(self.video_tab_ui(), "Video")
        self.setCentralWidget(tabs)

    def image_tab_ui(self):
        tab = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout()

        self.image_path = QtWidgets.QLineEdit()
        browse_btn = QtWidgets.QPushButton("Browse Image")
        browse_btn.clicked.connect(self.browse_image)

        self.message_input = QtWidgets.QLineEdit()
        self.image_password_input = QtWidgets.QLineEdit()
        self.image_password_input.setPlaceholderText("Encryption Key")
        self.image_password_input.setEchoMode(QtWidgets.QLineEdit.Password)

        encode_btn = QtWidgets.QPushButton("Encode Message")
        encode_btn.clicked.connect(self.encode_image)

        decode_btn = QtWidgets.QPushButton("Decode Message")
        decode_btn.clicked.connect(self.decode_image)

        self.output_label = QtWidgets.QLabel("Output:")

        layout.addWidget(self.image_path)
        layout.addWidget(browse_btn)
        layout.addWidget(self.message_input)
        layout.addWidget(self.image_password_input)
        layout.addWidget(encode_btn)
        layout.addWidget(decode_btn)
        layout.addWidget(self.output_label)
        tab.setLayout(layout)
        return tab

    def audio_tab_ui(self):
        tab = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout()

        self.audio_path = QtWidgets.QLineEdit()
        browse_audio_btn = QtWidgets.QPushButton("Browse Audio File")
        browse_audio_btn.clicked.connect(self.browse_audio)

        self.audio_message_input = QtWidgets.QLineEdit()
        self.audio_password_input = QtWidgets.QLineEdit()
        self.audio_password_input.setPlaceholderText("Encryption Key")
        self.audio_password_input.setEchoMode(QtWidgets.QLineEdit.Password)

        encode_audio_btn = QtWidgets.QPushButton("Encode Message")
        encode_audio_btn.clicked.connect(self.encode_audio)

        decode_audio_btn = QtWidgets.QPushButton("Decode Message")
        decode_audio_btn.clicked.connect(self.decode_audio)

        self.audio_output_label = QtWidgets.QLabel("Output:")

        layout.addWidget(self.audio_path)
        layout.addWidget(browse_audio_btn)
        layout.addWidget(self.audio_message_input)
        layout.addWidget(self.audio_password_input)
        layout.addWidget(encode_audio_btn)
        layout.addWidget(decode_audio_btn)
        layout.addWidget(self.audio_output_label)
        tab.setLayout(layout)
        return tab

    def video_tab_ui(self):
        tab = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout()

        self.video_path = QtWidgets.QLineEdit()
        browse_video_btn = QtWidgets.QPushButton("Browse Video File")
        browse_video_btn.clicked.connect(self.browse_video)

        self.video_message_input = QtWidgets.QLineEdit()
        self.video_password_input = QtWidgets.QLineEdit()
        self.video_password_input.setPlaceholderText("Encryption Key")
        self.video_password_input.setEchoMode(QtWidgets.QLineEdit.Password)

        encode_video_btn = QtWidgets.QPushButton("Encode Message")
        encode_video_btn.clicked.connect(self.encode_video)

        decode_video_btn = QtWidgets.QPushButton("Decode Message")
        decode_video_btn.clicked.connect(self.decode_video)

        self.video_output_label = QtWidgets.QLabel("Output:")

        layout.addWidget(self.video_path)
        layout.addWidget(browse_video_btn)
        layout.addWidget(self.video_message_input)
        layout.addWidget(self.video_password_input)
        layout.addWidget(encode_video_btn)
        layout.addWidget(decode_video_btn)
        layout.addWidget(self.video_output_label)
        tab.setLayout(layout)
        return tab

    # ---------- Browse Handlers ---------- #
    def browse_image(self):
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select Image", "", "Image Files (*.png *.bmp *.jpg *.jpeg)")
        if path:
            self.image_path.setText(path)

    def browse_audio(self):
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select Audio File", "", "Audio Files (*.wav)")
        if path:
            self.audio_path.setText(path)

    def browse_video(self):
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Select Video File", "", "Video Files (*.mp4 *.avi)")
        if path:
            self.video_path.setText(path)

    # ---------- Image Steganography ---------- #
    def encode_image(self):
        image_path = self.image_path.text()
        message = self.message_input.text()
        password = self.image_password_input.text()
        if not image_path or not message or not password:
            self.output_label.setText("Please fill in all fields")
            return

        encrypted = encrypt_message(message, password)
        binary = ''.join(format(ord(i), '08b') for i in encrypted + chr(0))

        img = Image.open(image_path)
        pixels = img.load()
        i = 0
        for y in range(img.size[1]):
            for x in range(img.size[0]):
                if i >= len(binary):
                    break
                r, g, b = pixels[x, y]
                r = (r & ~1) | int(binary[i])
                i += 1
                pixels[x, y] = (r, g, b)
            if i >= len(binary):
                break

        new_path = image_path.rsplit('.', 1)[0] + "_encoded.png"
        img.save(new_path)
        self.output_label.setText(f"Message encoded and saved as {new_path}")

    def decode_image(self):
        image_path = self.image_path.text()
        password = self.image_password_input.text()
        if not image_path or not password:
            self.output_label.setText("Please provide image and key")
            return

        img = Image.open(image_path)
        pixels = img.load()
        binary = ""

        for y in range(img.size[1]):
            for x in range(img.size[0]):
                r, g, b = pixels[x, y]
                binary += str(r & 1)

        chars = [binary[i:i+8] for i in range(0, len(binary), 8)]
        enc_msg = ""
        for ch in chars:
            if chr(int(ch, 2)) == chr(0):
                break
            enc_msg += chr(int(ch, 2))

        decrypted = decrypt_message(enc_msg, password)
        if decrypted is None:
            self.output_label.setText("Decryption failed. Check key.")
        else:
            self.output_label.setText(f"Decoded message: {decrypted}")

    # ---------- Audio Steganography ---------- #
    def encode_audio(self):
        audio_path = self.audio_path.text()
        message = self.audio_message_input.text()
        password = self.audio_password_input.text()
        if not audio_path or not message or not password:
            self.audio_output_label.setText("Please fill in all fields")
            return

        encrypted = encrypt_message(message, password) + chr(0)
        binary = ''.join(format(ord(i), '08b') for i in encrypted)

        with wave.open(audio_path, 'rb') as audio:
            params = audio.getparams()
            frames = bytearray(audio.readframes(audio.getnframes()))

        for i in range(len(binary)):
            frames[i] = (frames[i] & 254) | int(binary[i])

        new_path = audio_path.rsplit('.', 1)[0] + "_encoded.wav"
        with wave.open(new_path, 'wb') as new_audio:
            new_audio.setparams(params)
            new_audio.writeframes(frames)

        self.audio_output_label.setText(f"Message encoded and saved as {new_path}")

    def decode_audio(self):
        audio_path = self.audio_path.text()
        password = self.audio_password_input.text()
        if not audio_path or not password:
            self.audio_output_label.setText("Please provide audio and key")
            return

        with wave.open(audio_path, 'rb') as audio:
            frames = bytearray(audio.readframes(audio.getnframes()))

        binary = ''.join(str(frames[i] & 1) for i in range(len(frames)))
        chars = [binary[i:i+8] for i in range(0, len(binary), 8)]
        enc_msg = ""
        for ch in chars:
            if chr(int(ch, 2)) == chr(0):
                break
            enc_msg += chr(int(ch, 2))

        decrypted = decrypt_message(enc_msg, password)
        if decrypted is None:
            self.audio_output_label.setText("Decryption failed. Check key.")
        else:
            self.audio_output_label.setText(f"Decoded message: {decrypted}")

    # ---------- Video Steganography ---------- #
    def encode_video(self):
        path = self.video_path.text()
        message = self.video_message_input.text()
        password = self.video_password_input.text()
        if not path or not message or not password:
            self.video_output_label.setText("Please fill in all fields")
            return

        encrypted = encrypt_message(message, password) + chr(0)
        binary = ''.join(format(ord(c), '08b') for c in encrypted)

        cap = cv2.VideoCapture(path)
        width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
        height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
        fps = cap.get(cv2.CAP_PROP_FPS)

        fourcc = cv2.VideoWriter_fourcc(*'XVID')
        output_path = path.rsplit('.', 1)[0] + '_encoded.avi'
        out = cv2.VideoWriter(output_path, fourcc, fps, (width, height))

        idx = 0
        while cap.isOpened():
            ret, frame = cap.read()
            if not ret:
                break

            for y in range(frame.shape[0]):
                for x in range(frame.shape[1]):
                    if idx >= len(binary):
                        break
                    r = frame[y, x, 2]
                    frame[y, x, 2] = (r & ~1) | int(binary[idx])
                    idx += 1
                if idx >= len(binary):
                    break

            out.write(frame)

        cap.release()
        out.release()
        self.video_output_label.setText(f"Message encoded in video: {output_path}")

    def decode_video(self):
        path = self.video_path.text()
        password = self.video_password_input.text()
        if not path or not password:
            self.video_output_label.setText("Please provide video and key")
            return

        cap = cv2.VideoCapture(path)
        binary = ""
        while cap.isOpened():
            ret, frame = cap.read()
            if not ret:
                break

            for y in range(frame.shape[0]):
                for x in range(frame.shape[1]):
                    r = frame[y, x, 2]
                    binary += str(r & 1)

        cap.release()
        chars = [binary[i:i+8] for i in range(0, len(binary), 8)]
        enc_msg = ""
        for ch in chars:
            if chr(int(ch, 2)) == chr(0):
                break
            enc_msg += chr(int(ch, 2))

        decrypted = decrypt_message(enc_msg, password)
        if decrypted is None:
            self.video_output_label.setText("Decryption failed. Check key.")
        else:
            self.video_output_label.setText(f"Decoded message: {decrypted}")


# ---------- App Entry ---------- #
def main():
    app = QtWidgets.QApplication(sys.argv)
    auth = AuthManager()
    login = LoginWindow(auth)
    login.show()
    sys.exit(app.exec_())

if __name__ == '__main__':
    main()
