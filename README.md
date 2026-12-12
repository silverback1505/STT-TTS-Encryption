# Disclaimer & Educational Purpose
This application was developed by a student as an educational class project and is provided "as is" for learning, research, and experimental demonstration purposes only.

- Not Audited: While this software uses standard cryptographic primitives (AES-256-GCM and PBKDF2-HMAC-SHA256), it has not undergone a formal third-party security audit.

- Use at Your Own Risk: Do not rely on this tool as your sole safeguard for life-critical, legal, or high-risk communications.

- Limitation of Liability: The author makes no warranties regarding the security, reliability, or fitness of this software for any particular purpose and assumes no responsibility or liability for any data loss, interception, legal consequences, or damages resulting from its use.

# STT-TTS-Encryption (Acoustic FSK Voice Encryptor)
This is a Speech To Text (STT) – Text To Speech (TTS) Streamlit application that transcribes spoken voice, encrypts it with AES-256-GCM, and modulates the ciphertext into a Frequency-Shift Keying (FSK) acoustic modem signal which allows users to transmit encrypted voice messages over standard phone calls, voice notes, or radio channels without trusting third-party messaging platforms.

# Why I Built This
Most mainstream communication apps require users to trust a central company with their infrastructure, routing, or cloud storage. Centralized providers can log metadata, suffer data breaches, or expose private conversations to unauthorized third parties. This application explores how everyday users can encrypt voice communications locally without relying on centralized servers.
This application was created to give everyday users an accessible, self-contained way to protect sensitive voice communications. By converting speech into authenticated ciphertext and encoding it as an acoustic modem signal (.wav), you can transmit private messages across ordinary voice channels and via file transfers where intermediaries and telecom carriers only hear harmless modem tones.

# Two Versions: Cloud Hosted vs. Locally Hosted
This repository includes two versions designed for different use cases described in Table 1 below:


|            **Edition**         |        **File**          |                 **Hosting**                |               **Speech Engine**           |                                              **Best For**                                            |
| ------------------------------ | ------------------------ | ------------------------------------------ | ----------------------------------------- | ---------------------------------------------------------------------------------------------------- |
|       **v2 · Cloud Demo**      |    `appv2.py`            | Streamlit Cloud (`https://stt-tts-encryption-nb7ajwzcokosvvmummx2ra.streamlit.app/`) | `SpeechRecognition` (Google API) & `gTTS` | Instant browser testing of the FSK modem workflow. *(Unencrypted audio/text touches external APIs.)* |
| **v3 · High-Security Offline** | `high_security_app_v3.py` |           **Local Host Only**              | `faster-whisper` (`base.en`) & `pyttsx3`  | **Maximum privacy.** 100% offline execution—unencrypted voice and text never leave your hardware.    |


# How It Works
1. Sender · Encrypt (Voice -> Encrypted Audio)
  1.	Capture & Transcribe: Record live via microphone or upload an audio file (.mp3, .wav, .m4a). Audio is normalized via ffmpeg to mono 16 kHz PCM and transcribed to text.
  2.	Key Derivation & Encryption: Your passphrase (minimum 12 characters) is combined with a random 16-byte salt and run through PBKDF2-HMAC-SHA256 (480,000 iterations) to derive a 256-bit key, then encrypted with AES-256-GCM using a random 12-byte nonce.
  3.	Packet Framing: The binary payload (salt + nonce + ciphertext) is wrapped in a structured frame:
      o	Preamble: 0xAAAAAAAA (4 bytes)
      o	Sync Marker: 0x7E (1 byte)
      o	Payload Length: 2-byte big-endian unsigned integer (>H, max 65,535 bytes)
      o	Checksum: 4-byte CRC32 (>I)
  4. 	FSK Modulation: Bits are modulated into continuous-phase sine waves at 48 kHz and 300 baud (1200 Hz = 0, 2200 Hz = 1) and exported as encrypted_modem.wav.
2. Receiver · Decrypt (Encrypted Audio -> Spoken Voice)
  1.	Input: Upload encrypted_modem.wav (or record incoming modem tones live via microphone in v3).
  2.	Quadrature Demodulation & Verification: The receiver demodulates the 1200 Hz / 2200 Hz tones, locates the 0xAAAAAAAA preamble and 0x7E sync byte, and verifies the CRC32 checksum. (v3 adds 16x sub-bit phase search and amplitude normalization for over-the-air speaker-to-mic capture.)
  3.	Decryption & Playback: AES-256-GCM authenticates and decrypts the message using your shared passphrase, and Text-to-Speech (TTS) synthesizes spoken playback.

# Running Locally
## Option A: v3 High-Security Offline Edition (Recommended)
* Prerequisites: Python 3.9+, microphone/speakers. (Linux users also need sudo apt install espeak-ng for pyttsx3.)


#1. Clone the repository

    git clone https://github.com/silverback1505/STT-TTS-Encryption.git
    cd STT-TTS-Encryption
   
* Or click **Code** in the top right corner of the repository page **-> Download ZIP** and extract the folder if Git is not installed

#2. Install v3 offline dependencies

    python -m pip install -r requirements_v3.txt

#3. Launch v3

    python -m streamlit run high_security_app_v3.py
    

(Note: On first launch, faster-whisper downloads the ~145 MB base.en model once. Afterward, it runs completely offline.)

# Option B: v2 Cloud Demonstrator Locally

    python -m pip install -r requirements.txt

    python -m streamlit run appv2.py


# Security Best Practices
- Use v3 for Sensitive Communications: Only run high_security_app_v3.py locally when handling confidential messages so raw audio never touches cloud servers.

- Out-of-Band Passphrase Sharing: Never send your 12+ character passphrase over the same channel used to transmit encrypted_modem.wav.

- Do not use v2 for sensitive communications. Unencrypted audio data will be sent to 3rd party servers. 

This project is open source for educational review transparency.

