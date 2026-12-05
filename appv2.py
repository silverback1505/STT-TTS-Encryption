#=========================================
#Import all tools required for application
#========================================

import os
import struct
import zlib
import subprocess
import tempfile
import imageio_ffmpeg
FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()

import streamlit as st
import speech_recognition as sr
import numpy as np

from scipy.io import wavfile
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from gtts import gTTS
from io import BytesIO

#=========================================================
#Configure UI of app to look better than default 
#=========================================================

st.set_page_config(
    page_title="Secure Audio Encryption",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
    /* Main background and typography */
    .stApp {
        background-color: #0f172a;
        color: #ffffff;
    }
    [data-testid="stHeader"] { background: rgba(248,250,252,0.85); }
    [data-testid="stSidebar"] { background-color: #102044; }
    [data-testid="stSidebar"] * { color: #f8fafc; }

    /* Main content width */
    .block-container {
        padding-top: 2rem;
        padding-bottom: 3rem;
        max-width: 1200px;
    }

    /* Main title */
    .main-title {
        font-size: clamp(28px, 4vw, 42px);
        font-weight: 850;
        letter-spacing: -1.2px;
        color: #ffffff;
        text-align: center;
        margin-bottom: 5px;
    }

    .subtitle {
        text-align: center;
        color: #cbd5e1;
        font-size: 16px;
        margin-bottom: 30px;
    }

    /* Section headings */
    .section-title {
        font-size: 23px;
        font-weight: 700;
        color: #1e3a8a;
        margin-top: 15px;
        margin-bottom: 12px;
    }

    /* Information cards */
    .info-card {
        background-color: white;
        padding: 22px;
        border-radius: 12px;
        border: 1px solid #e2e8f0;
        box-shadow: 0 2px 8px rgba(0,0,0,0.04);
        margin-bottom: 15px;
    }

    /* Buttons */
    div.stButton > button {
        background: linear-gradient(90deg, #1d4ed8, #2563eb);
        color: white;
        border-radius: 10px;
        border: 0;
        padding: 0.7rem 1rem;
        font-weight: 700;
        min-height: 2.8rem;
        width: 100%;
        transition: all 0.2s ease;
    }

    div.stButton > button:hover {
        background: #1e40af;
        color: white;
        border: 0;
        transform: translateY(-1px);
    }

    /* Tabs */
    button[data-baseweb="tab"] {
        font-weight: 700;
        padding: 0.8rem 1.1rem;
    }
    button[data-baseweb="tab"][aria-selected="true"] {
        color: #1d4ed8;
    }
    [data-testid="stFileUploader"] section {
        background: #ffffff;
        border: 1px dashed #93a9ce;
        border-radius: 12px;
    }
    [data-testid="stAudioInput"] {
        background: #ffffff;
        border-radius: 12px;
        padding: 0.5rem;
    }

    /* Download buttons */
    div.stDownloadButton > button {
        border-radius: 8px;
        font-weight: 600;
        width: 100%;
    }

    /* Divider */
    hr {
        margin-top: 25px;
        margin-bottom: 25px;
    }
</style>
""", unsafe_allow_html=True)

# ==========================================================
# 1. APPLICATION HEADER
# ==========================================================

st.markdown(
    '<div class="main-title">🔐 Secure Audio Encryption</div>',
    unsafe_allow_html=True
)
st.markdown(
    '<div class="subtitle">Secure audio communication using speech recognition, AES-256-GCM and FSK modulation</div>',
    unsafe_allow_html=True
)
st.divider()


# ==========================================================
# 2. MODEM CONFIGURATION
# ==========================================================

SAMPLE_RATE = 48000
BAUD_RATE = 300

FREQ_0 = 1200
FREQ_1 = 2200

SAMPLES_PER_BIT = SAMPLE_RATE // BAUD_RATE


# ==========================================================
# 3. ENCRYPTION FUNCTIONS
# ==========================================================

def derive_key(password, salt):

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
    )

    return kdf.derive(password.encode("utf-8"))


def encrypt_message(plaintext, password):

    salt = os.urandom(16)
    nonce = os.urandom(12)

    key = derive_key(password, salt)

    aesgcm = AESGCM(key)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode("utf-8"),
        None
    )

    return salt + nonce + ciphertext


def decrypt_message(encrypted_payload, password):

    if len(encrypted_payload) < 29:
        raise ValueError("Invalid encrypted payload.")

    salt = encrypted_payload[:16]
    nonce = encrypted_payload[16:28]
    ciphertext = encrypted_payload[28:]

    key = derive_key(password, salt)

    aesgcm = AESGCM(key)

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        None
    )

    return plaintext.decode("utf-8")


# ==========================================================
# 4. CONVERT ENCRYPTED BYTES INTO BITS
# ==========================================================

def bytes_to_bits(data):

    bits = []

    for byte in data:

        for i in range(7, -1, -1):

            bits.append((byte >> i) & 1)

    return bits


def bits_to_bytes(bits):

    output = bytearray()

    for i in range(0, len(bits) - 7, 8):

        byte = 0

        for bit in bits[i:i+8]:

            byte = (byte << 1) | bit

        output.append(byte)

    return bytes(output)


# ==========================================================
# 5. ENCRYPTED AUDIO GENERATION
# ==========================================================

def encode_payload_to_wav(payload, filename):

    if len(payload) > 65535:
        raise ValueError("Encrypted message is too large.")

    preamble = b"\xAA\xAA\xAA\xAA"
    sync = b"\x7E"

    length_prefix = struct.pack(">H", len(payload))

    crc = struct.pack(
        ">I",
        zlib.crc32(payload) & 0xFFFFFFFF
    )

    frame = (
        preamble
        + sync
        + length_prefix
        + payload
        + crc
    )

    bits = bytes_to_bits(frame)

    audio_chunks = []

    phase = 0.0

    t = np.arange(SAMPLES_PER_BIT) / SAMPLE_RATE

    for bit in bits:

        freq = FREQ_1 if bit == 1 else FREQ_0

        wave_segment = 0.8 * np.sin(
            phase + 2 * np.pi * freq * t
        )

        phase = (
            phase
            + 2 * np.pi * freq
            * (SAMPLES_PER_BIT / SAMPLE_RATE)
        ) % (2 * np.pi)

        audio_chunks.append(wave_segment)

    silence = np.zeros(int(SAMPLE_RATE * 0.2))

    full_signal = np.concatenate(
        [silence] + audio_chunks + [silence]
    )

    pcm_data = np.int16(full_signal * 32767)

    wavfile.write(
        filename,
        SAMPLE_RATE,
        pcm_data
    )


# ==========================================================
# 6. RECOVER ENCRYPTED AUDIO
# ==========================================================

def decode_audio_to_payload(input_audio_path):

    clean_wav = os.path.join(
        os.path.dirname(input_audio_path),
        "modem_clean.wav"
    )

    subprocess.run(
        [
            FFMPEG,
            "-y",
            "-i", input_audio_path,
            "-ar", str(SAMPLE_RATE),
            "-ac", "1",
            "-c:a", "pcm_s16le",
            clean_wav
        ],
        check=True,
        capture_output=True
    )

    sample_rate, data = wavfile.read(clean_wav)

    if sample_rate != SAMPLE_RATE:
        raise ValueError("Unexpected audio sample rate.")

    if data.ndim > 1:
        data = data.mean(axis=1)

    if np.issubdtype(data.dtype, np.integer):

        max_value = max(
            abs(np.iinfo(data.dtype).min),
            np.iinfo(data.dtype).max
        )

        data = data.astype(np.float32) / max_value

    else:
        data = data.astype(np.float32)

    # Find the beginning of the modem signal
    active = np.where(np.abs(data) > 0.01)[0]

    if len(active) == 0:
        raise ValueError("No audio signal detected.")

    start_idx = active[0]

    t = np.arange(SAMPLES_PER_BIT) / SAMPLE_RATE

    ref0_sin = np.sin(2 * np.pi * FREQ_0 * t)
    ref0_cos = np.cos(2 * np.pi * FREQ_0 * t)

    ref1_sin = np.sin(2 * np.pi * FREQ_1 * t)
    ref1_cos = np.cos(2 * np.pi * FREQ_1 * t)

    bits = []

    for pos in range(
        start_idx,
        len(data) - SAMPLES_PER_BIT + 1,
        SAMPLES_PER_BIT
    ):

        chunk = data[pos:pos + SAMPLES_PER_BIT]

        power_0 = (
            np.dot(chunk, ref0_sin) ** 2
            + np.dot(chunk, ref0_cos) ** 2
        )

        power_1 = (
            np.dot(chunk, ref1_sin) ** 2
            + np.dot(chunk, ref1_cos) ** 2
        )

        bits.append(1 if power_1 > power_0 else 0)

    raw_bytes = bits_to_bytes(bits)

    # Locate preamble and synchronization marker
    preamble = b"\xAA\xAA\xAA\xAA"
    sync = b"\x7E"

    preamble_index = raw_bytes.find(preamble)

    if preamble_index == -1:
        raise ValueError("Preamble not detected.")

    sync_index = raw_bytes.find(
        sync,
        preamble_index + len(preamble)
    )

    if sync_index == -1:
        raise ValueError("Synchronization marker not found.")

    cursor = sync_index + 1

    if len(raw_bytes) < cursor + 2:
        raise ValueError("Incomplete audio frame.")

    payload_len = struct.unpack(
        ">H",
        raw_bytes[cursor:cursor + 2]
    )[0]

    cursor += 2

    required_end = cursor + payload_len + 4

    if len(raw_bytes) < required_end:
        raise ValueError("Incomplete encrypted message.")

    recovered_payload = raw_bytes[cursor:cursor + payload_len]

    cursor += payload_len

    received_crc = struct.unpack(
        ">I",
        raw_bytes[cursor:cursor + 4]
    )[0]

    calculated_crc = zlib.crc32(
        recovered_payload
    ) & 0xFFFFFFFF

    if received_crc != calculated_crc:
        raise ValueError(
            "CRC mismatch. Audio may be corrupted."
        )

    return recovered_payload


# ==========================================================
# 7. SPEECH TO TEXT
# ==========================================================

def speech_to_text(audio_path):

    recognizer = sr.Recognizer()

    with sr.AudioFile(audio_path) as source:

        audio = recognizer.record(source)

    return recognizer.recognize_google(audio)


# ==========================================================
# 8. TEXT TO SPEECH
# ==========================================================

def text_to_speech(text):

    tts = gTTS(
        text=text,
        lang="en"
    )

    audio_buffer = BytesIO()

    tts.write_to_fp(audio_buffer)

    audio_buffer.seek(0)

    return audio_buffer.read()


# ==========================================================
# 9. MAIN APPLICATION NAVIGATION
# ==========================================================

sender_tab, receiver_tab, about_tab = st.tabs([
    "📤 Sender · Encrypt",
    "📥 Receiver · Decrypt",
    "ℹ️ About the System"
])


# ==========================================================
# 10. SENDER: ENCRYPT AUDIO
# ==========================================================

with sender_tab:

        st.header("Sender: Encrypt Audio")

        input_method = st.radio(
            "Choose audio input",
            ["Upload Audio File", "Live Microphone Recording"],
            horizontal=True
        )

        audio_data = None
        audio_filename = None

        # Upload existing audio
        if input_method == "Upload Audio File":

            uploaded_audio = st.file_uploader(
                "Upload MP3, WAV or M4A",
                type=["mp3", "wav", "m4a"]
            )

            if uploaded_audio is not None:

                audio_data = uploaded_audio.getvalue()

                audio_filename = "uploaded_audio"

                st.audio(audio_data)

        # Record live microphone audio
        elif input_method == "Live Microphone Recording":

            st.write(
                "Select the microphone control below "
                "to record your message."
            )

            recorded_audio = st.audio_input(
                "Record your message",
                sample_rate=16000
            )

            if recorded_audio is not None:

                audio_data = recorded_audio.getvalue()

                audio_filename = "live_recording"

                st.success("Recording captured.")

                st.audio(
                    audio_data,
                    format="audio/wav"
                )

        # Password entry
        password = st.text_input(
            "Encryption password",
            type="password",
            help="Use a strong password and share it securely with the receiver."
        )

        # Start encryption
        if st.button(
            "Encrypt Audio",
            type="primary",
            use_container_width=True
        ):

            if audio_data is None:

                st.error("Please upload or record audio.")

            elif len(password) < 12:

                st.error(
                    "Please use a password of at least 12 characters."
                )

            else:

                try:

                    with st.spinner(
                        "Converting speech and encrypting message..."
                    ):

                        with tempfile.TemporaryDirectory() as temp:

                            input_path = os.path.join(
                                temp,
                                audio_filename
                            )

                            wav_path = os.path.join(
                                temp,
                                "speech.wav"
                            )

                            output_path = os.path.join(
                                temp,
                                "encrypted_modem.wav"
                            )

                            # Save audio
                            with open(input_path, "wb") as f:

                                f.write(audio_data)

                            # Convert to standard WAV
                            subprocess.run(
                                [
                                    FFMPEG,
                                    "-y",
                                    "-i", input_path,
                                    "-ar", "16000",
                                    "-ac", "1",
                                    "-c:a", "pcm_s16le",
                                    wav_path
                                ],
                                check=True,
                                capture_output=True
                            )

                            # Speech recognition
                            recognized_text = speech_to_text(
                                wav_path
                            )

                            st.subheader("Recognized Message")

                            st.write(recognized_text)

                            # Encrypt the text
                            encrypted_payload = encrypt_message(
                                recognized_text,
                                password
                            )

                            # Modulate encrypted bytes into audio
                            encode_payload_to_wav(
                                encrypted_payload,
                                output_path
                            )

                            # Read output file
                            with open(output_path, "rb") as f:

                                encrypted_audio = f.read()

                            st.success(
                                "Message successfully encrypted!"
                            )

                            st.subheader("Encrypted Audio")

                            st.audio(
                                encrypted_audio,
                                format="audio/wav"
                            )

                            st.download_button(
                                "Download Encrypted WAV",
                                data=encrypted_audio,
                                file_name="encrypted_audio.wav",
                                mime="audio/wav",
                                use_container_width=True
                            )

                except sr.UnknownValueError:

                    st.error(
                        "Speech could not be understood. "
                        "Try recording again."
                    )

                except sr.RequestError:

                    st.error(
                        "Google speech recognition is unavailable. "
                        "Check your internet connection."
                    )

                except subprocess.CalledProcessError:

                    st.error(
                        "FFmpeg could not convert the audio. "
                        "Check your FFmpeg installation and input file."
                    )

                except Exception as e:

                    st.error(f"Processing failed: {e}")


    # ==========================================================
    # 11. RECEIVER: DECRYPT AUDIO
    # ==========================================================



with receiver_tab:

        st.header("Receiver: Decrypt Audio")

        st.write(
            "Upload the encrypted WAV file received from the sender."
        )

        uploaded_encrypted_audio = st.file_uploader(
            "Upload encrypted WAV",
            type=["wav"]
        )

        password = st.text_input(
            "Decryption password",
            type="password",
            key="receiver_password"
        )

        if st.button(
            "Decrypt Audio",
            type="primary",
            use_container_width=True
        ):

            if uploaded_encrypted_audio is None:

                st.error("Please upload an encrypted WAV file.")

            elif not password:

                st.error("Please enter your decryption password.")

            else:

                try:

                    with st.spinner(
                        "Recovering and decrypting message..."
                    ):

                        with tempfile.TemporaryDirectory() as temp:

                            input_path = os.path.join(
                                temp,
                                "received.wav"
                            )

                            # Save received audio
                            with open(input_path, "wb") as f:

                                f.write(
                                    uploaded_encrypted_audio.getvalue()
                                )

                            # Recover encrypted bytes
                            recovered_bytes = decode_audio_to_payload(
                                input_path
                            )

                            # AES decryption
                            decrypted_text = decrypt_message(
                                recovered_bytes,
                                password
                            )

                            st.success(
                                "Decryption successful!"
                            )

                            st.subheader("Recovered Message")

                            st.write(decrypted_text)

                            # Convert recovered text to speech
                            speech_data = text_to_speech(
                                decrypted_text
                            )

                            st.subheader("Recovered Speech")

                            st.audio(
                                speech_data,
                                format="audio/mp3"
                            )

                            # Download recovered speech
                            st.download_button(
                                "Download Recovered MP3",
                                data=speech_data,
                                file_name="recovered_speech.mp3",
                                mime="audio/mpeg",
                                use_container_width=True
                            )

                            # Download recovered text
                            st.download_button(
                                "Download Recovered Text",
                                data=decrypted_text,
                                file_name="recovered_message.txt",
                                mime="text/plain",
                                use_container_width=True
                            )

                except Exception:

                    st.error(
                        "Unable to recover the message. "
                        "Check that the encrypted audio is valid "
                        "and that you entered the correct password."
                    )


with about_tab:
    st.header("About This System")
    st.write("This application demonstrates a complete audio-message workflow, from speech capture to encrypted audio transmission and message recovery.")
    st.markdown("""
    **Processing stages**

    1. **Speech recognition:** converts the recorded or uploaded speech into text.
    2. **Key derivation:** PBKDF2-HMAC-SHA256 derives a 256-bit key from the password and a random salt.
    3. **Encryption:** AES-256-GCM encrypts and authenticates the message.
    4. **FSK modulation:** encrypted bytes are encoded as audio using two frequencies.
    5. **Frame validation:** the receiver checks the frame and CRC before decryption.
    6. **Recovery:** the decrypted text can be converted back into speech.
    """)
    st.info("The speech-recognition and text-to-speech steps use online services. Avoid entering sensitive spoken content if that data must remain entirely offline.")

# ==========================================================
# 12. APPLICATION FOOTER
# ==========================================================

st.divider()

st.markdown(
    '<div style="text-align:center;color:#64748b;font-size:0.85rem;padding:12px 0;">Secure Audio Encryption · AES-256-GCM · FSK Modulation</div>',
    unsafe_allow_html=True
)
