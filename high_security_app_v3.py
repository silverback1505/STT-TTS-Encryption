# =========================================================
# Import all tools required for application
# =========================================================

import os
import struct
import zlib
import subprocess
import tempfile
import imageio_ffmpeg

FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()

import streamlit as st
import numpy as np
import pyttsx3

from faster_whisper import WhisperModel
from scipy.io import wavfile
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# =========================================================
# Configure UI of app
# =========================================================

st.set_page_config(
    page_title="Secure Audio Encryption v3 (Offline)",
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


# =========================================================
# 1. APPLICATION HEADER & OFFLINE MODEL CACHE
# =========================================================

@st.cache_resource
def load_whisper_model():
    # Downloads ~145 MB once on first run, then runs 100% offline on CPU
    return WhisperModel("base.en", device="cpu", compute_type="int8")


st.markdown(
    '<div class="main-title">🔐 Secure Audio Encryption (Offline v3)</div>',
    unsafe_allow_html=True
)
st.markdown(
    '<div class="subtitle">100% local voice encryption using offline Whisper STT, AES-256-GCM, and FSK audio modulation</div>',
    unsafe_allow_html=True
)
st.divider()


# =========================================================
# 2. MODEM CONFIGURATION
# =========================================================

SAMPLE_RATE = 48000
BAUD_RATE = 300

FREQ_0 = 1200
FREQ_1 = 2200

SAMPLES_PER_BIT = SAMPLE_RATE // BAUD_RATE


# =========================================================
# 3. ENCRYPTION FUNCTIONS
# =========================================================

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


# =========================================================
# 4. CONVERT ENCRYPTED BYTES INTO BITS
# =========================================================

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
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | bit
        output.append(byte)
    return bytes(output)


# =========================================================
# 5. ENCRYPTED AUDIO GENERATION (FSK MODULATOR)
# =========================================================

def encode_payload_to_wav(payload, filename):
    if len(payload) > 65535:
        raise ValueError("Encrypted message is too large.")

    preamble = b"\xAA\xAA\xAA\xAA"
    sync = b"\x7E"
    length_prefix = struct.pack(">H", len(payload))
    crc = struct.pack(">I", zlib.crc32(payload) & 0xFFFFFFFF)

    frame = preamble + sync + length_prefix + payload + crc
    bits = bytes_to_bits(frame)

    audio_chunks = []
    phase = 0.0
    t = np.arange(SAMPLES_PER_BIT) / SAMPLE_RATE

    for bit in bits:
        freq = FREQ_1 if bit == 1 else FREQ_0
        wave_segment = 0.8 * np.sin(phase + 2 * np.pi * freq * t)
        phase = (
            phase + 2 * np.pi * freq * (SAMPLES_PER_BIT / SAMPLE_RATE)
        ) % (2 * np.pi)
        audio_chunks.append(wave_segment)

    silence = np.zeros(int(SAMPLE_RATE * 0.25))
    full_signal = np.concatenate([silence] + audio_chunks + [silence])
    pcm_data = np.int16(full_signal * 32767)

    wavfile.write(filename, SAMPLE_RATE, pcm_data)


# =========================================================
# 6. RECOVER ENCRYPTED AUDIO (PHASE-ALIGNED FSK DEMODULATOR)
# =========================================================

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
        max_value = max(abs(np.iinfo(data.dtype).min), np.iinfo(data.dtype).max)
        data = data.astype(np.float32) / max_value
    else:
        data = data.astype(np.float32)

    peak = np.max(np.abs(data))
    if peak < 0.005:
        raise ValueError("No audio signal detected (recording too quiet).")

    # Normalize audio amplitude to handle varying microphone distances
    data = data / peak

    active = np.where(np.abs(data) > 0.05)[0]
    base_start = max(0, active[0] - SAMPLES_PER_BIT) if len(active) > 0 else 0

    t = np.arange(SAMPLES_PER_BIT) / SAMPLE_RATE
    ref0_sin = np.sin(2 * np.pi * FREQ_0 * t)
    ref0_cos = np.cos(2 * np.pi * FREQ_0 * t)
    ref1_sin = np.sin(2 * np.pi * FREQ_1 * t)
    ref1_cos = np.cos(2 * np.pi * FREQ_1 * t)

    preamble = b"\xAA\xAA\xAA\xAA"
    sync = b"\x7E"

    # Search across 16 sub-bit phase offsets so live mic noise doesn't misalign bit boundaries
    step = max(1, SAMPLES_PER_BIT // 16)
    last_error = "Preamble not detected."

    for offset in range(0, SAMPLES_PER_BIT, step):
        start_idx = base_start + offset
        if start_idx + SAMPLES_PER_BIT >= len(data):
            continue

        num_bits = (len(data) - start_idx) // SAMPLES_PER_BIT
        if num_bits < 96:
            continue

        # Vectorized quadrature demodulation across all bit windows at once
        frames = data[start_idx:start_idx + num_bits * SAMPLES_PER_BIT].reshape(
            num_bits, SAMPLES_PER_BIT
        )

        power_0 = (frames @ ref0_sin) ** 2 + (frames @ ref0_cos) ** 2
        power_1 = (frames @ ref1_sin) ** 2 + (frames @ ref1_cos) ** 2
        bits = (power_1 > power_0).astype(np.uint8).tolist()

        # Check all 8 bit-shift alignments within the byte stream
        for bit_shift in range(8):
            raw_bytes = bits_to_bytes(bits[bit_shift:])
            preamble_index = raw_bytes.find(preamble)

            if preamble_index == -1:
                continue

            sync_index = raw_bytes.find(sync, preamble_index + len(preamble))
            if sync_index == -1:
                last_error = "Synchronization marker not found."
                continue

            cursor = sync_index + 1
            if len(raw_bytes) < cursor + 2:
                last_error = "Incomplete audio frame."
                continue

            payload_len = struct.unpack(">H", raw_bytes[cursor:cursor + 2])[0]
            cursor += 2
            required_end = cursor + payload_len + 4

            if len(raw_bytes) < required_end:
                last_error = "Incomplete encrypted message."
                continue

            recovered_payload = raw_bytes[cursor:cursor + payload_len]
            cursor += payload_len

            received_crc = struct.unpack(">I", raw_bytes[cursor:cursor + 4])[0]
            calculated_crc = zlib.crc32(recovered_payload) & 0xFFFFFFFF

            if received_crc != calculated_crc:
                last_error = "CRC mismatch. Audio may be corrupted or too noisy."
                continue

            return recovered_payload

    raise ValueError(last_error)


# =========================================================
# 7. OFFLINE SPEECH TO TEXT (FASTER-WHISPER)
# =========================================================

def speech_to_text(audio_path):
    model = load_whisper_model()
    segments, _ = model.transcribe(audio_path, beam_size=5, vad_filter=True)
    transcript = " ".join(segment.text.strip() for segment in segments).strip()

    if not transcript:
        raise ValueError("No intelligible speech detected in the audio.")

    return transcript


# =========================================================
# 8. OFFLINE TEXT TO SPEECH (PYTTSX3)
# =========================================================

def text_to_speech(text, temp_dir):
    raw_tts_path = os.path.join(temp_dir, "tts_raw.wav")
    clean_tts_path = os.path.join(temp_dir, "tts_clean.wav")

    engine = pyttsx3.init()
    engine.setProperty("rate", 170)
    engine.save_to_file(text, raw_tts_path)
    engine.runAndWait()
    engine.stop()

    # Normalize via ffmpeg so Streamlit's st.audio plays cleanly on all OSes
    subprocess.run(
        [
            FFMPEG,
            "-y",
            "-i", raw_tts_path,
            "-ar", "22050",
            "-ac", "1",
            "-c:a", "pcm_s16le",
            clean_tts_path
        ],
        check=True,
        capture_output=True
    )

    with open(clean_tts_path, "rb") as f:
        return f.read()


# =========================================================
# 9. MAIN APPLICATION NAVIGATION
# =========================================================

sender_tab, receiver_tab, about_tab = st.tabs([
    "📤 Sender · Encrypt",
    "📥 Receiver · Decrypt",
    "ℹ️ About the System"
])


# =========================================================
# 10. SENDER: ENCRYPT AUDIO
# =========================================================

with sender_tab:
    st.header("Sender: Encrypt Audio")

    input_method = st.radio(
        "Choose audio input",
        ["Upload Audio File", "Live Microphone Recording"],
        horizontal=True,
        key="sender_input_method"
    )

    audio_data = None
    audio_filename = None

    if input_method == "Upload Audio File":
        uploaded_audio = st.file_uploader(
            "Upload MP3, WAV or M4A",
            type=["mp3", "wav", "m4a"],
            key="sender_uploader"
        )
        if uploaded_audio is not None:
            audio_data = uploaded_audio.getvalue()
            audio_filename = "uploaded_audio"
            st.audio(audio_data)

    elif input_method == "Live Microphone Recording":
        st.write("Select the microphone control below to record your message.")
        recorded_audio = st.audio_input(
            "Record your message",
            sample_rate=16000,
            key="sender_mic"
        )
        if recorded_audio is not None:
            audio_data = recorded_audio.getvalue()
            audio_filename = "live_recording.wav"
            st.success("Recording captured.")
            st.audio(audio_data, format="audio/wav")

    password = st.text_input(
        "Encryption password",
        type="password",
        key="sender_password",
        help="Use a strong password (12+ characters) and share it out-of-band with the receiver."
    )

    if st.button("Encrypt Audio", type="primary", use_container_width=True):
        if audio_data is None:
            st.error("Please upload or record audio.")
        elif len(password) < 12:
            st.error("Please use a password of at least 12 characters.")
        else:
            try:
                with st.spinner("Transcribing offline, encrypting, and generating FSK audio..."):
                    with tempfile.TemporaryDirectory() as temp:
                        input_path = os.path.join(temp, audio_filename)
                        wav_path = os.path.join(temp, "speech.wav")
                        output_path = os.path.join(temp, "encrypted_modem.wav")

                        with open(input_path, "wb") as f:
                            f.write(audio_data)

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

                        recognized_text = speech_to_text(wav_path)

                        st.subheader("Recognized Message (Local STT)")
                        st.write(recognized_text)

                        encrypted_payload = encrypt_message(recognized_text, password)
                        encode_payload_to_wav(encrypted_payload, output_path)

                        with open(output_path, "rb") as f:
                            encrypted_audio = f.read()

                        st.success("Message successfully encrypted offline!")
                        st.subheader("Encrypted Modem Audio")
                        st.audio(encrypted_audio, format="audio/wav")

                        st.download_button(
                            label="⬇️ Download Encrypted Audio (.wav)",
                            data=encrypted_audio,
                            file_name="encrypted_modem.wav",
                            mime="audio/wav",
                            use_container_width=True
                        )

            except Exception as e:
                st.error(f"Encryption failed: {e}")


# =========================================================
# 11. RECEIVER: DECRYPT AUDIO
# =========================================================

with receiver_tab:
    st.header("Receiver: Decrypt Audio")

    rx_input_method = st.radio(
        "Choose encrypted audio input",
        ["Upload Encrypted Audio", "Live Microphone Recording"],
        horizontal=True,
        key="receiver_input_method"
    )

    rx_audio_data = None
    rx_audio_filename = None

    if rx_input_method == "Upload Encrypted Audio":
        uploaded_cipher = st.file_uploader(
            "Upload Encrypted Audio (WAV, MP3, M4A)",
            type=["wav", "mp3", "m4a"],
            key="receiver_uploader"
        )
        if uploaded_cipher is not None:
            rx_audio_data = uploaded_cipher.getvalue()
            rx_audio_filename = "cipher_upload"
            st.audio(rx_audio_data)

    elif rx_input_method == "Live Microphone Recording":
        st.info(
            "Tip: Start recording just before playing the encrypted audio into your microphone, "
            "and keep background noise low."
        )
        recorded_cipher = st.audio_input(
            "Record incoming encrypted modem tones",
            sample_rate=48000,
            key="receiver_mic"
        )
        if recorded_cipher is not None:
            rx_audio_data = recorded_cipher.getvalue()
            rx_audio_filename = "cipher_mic.wav"
            st.success("Encrypted signal recorded.")
            st.audio(rx_audio_data, format="audio/wav")

    rx_password = st.text_input(
        "Decryption password",
        type="password",
        key="receiver_password",
        help="Enter the exact password used by the sender."
    )

    if st.button("Decrypt Audio", type="primary", use_container_width=True):
        if rx_audio_data is None:
            st.error("Please upload or record encrypted audio.")
        elif not rx_password:
            st.error("Please enter the decryption password.")
        else:
            try:
                with st.spinner("Demodulating FSK tones, decrypting, and synthesizing voice offline..."):
                    with tempfile.TemporaryDirectory() as temp:
                        rx_input_path = os.path.join(temp, rx_audio_filename)

                        with open(rx_input_path, "wb") as f:
                            f.write(rx_audio_data)

                        recovered_payload = decode_audio_to_payload(rx_input_path)
                        decrypted_text = decrypt_message(recovered_payload, rx_password)
                        tts_audio_bytes = text_to_speech(decrypted_text, temp)

                        st.success("Message successfully decrypted!")
                        st.subheader("Decrypted Message")
                        st.write(decrypted_text)

                        st.subheader("Spoken Playback (Local TTS)")
                        st.audio(tts_audio_bytes, format="audio/wav")

                        st.download_button(
                            label="⬇️ Download Decrypted Speech (.wav)",
                            data=tts_audio_bytes,
                            file_name="decrypted_message.wav",
                            mime="audio/wav",
                            use_container_width=True
                        )

            except Exception as e:
                st.error(f"Decryption failed: {e}")


# =========================================================
# 12. ABOUT THE SYSTEM
# =========================================================

with about_tab:
    st.header("About the System")
    st.markdown("""
    ### Why This Exists
    Mainstream communication platforms require trusting central companies that can log metadata,
    suffer breaches, or be compelled to hand over communications. **Secure Audio Encryption v3**
    runs **100% locally** on your device—no cloud STT/TTS APIs, no servers, and no accounts.

    ### Technical Pipeline
    * **Offline Speech-to-Text:** Uses `faster-whisper` (`base.en`) locally on your CPU.
    * **Authenticated Encryption:** Derives a 256-bit key via `PBKDF2-HMAC-SHA256` (`480,000` iterations)
      and encrypts messages using `AES-256-GCM`.
    * **Acoustic FSK Modem:** Modulates ciphertext into `1200 Hz` / `2200 Hz` continuous-phase audio tones
      at `300 baud` with a `0xAAAAAAAA` preamble, `0x7E` sync marker, and `CRC32` integrity check.
    * **Offline Text-to-Speech:** Reconstructs spoken audio locally via `pyttsx3`.
    """)
