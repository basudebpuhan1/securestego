import base64
import io
import json
import tempfile
from pathlib import Path

import streamlit as st
from PIL import Image

from src.steganography.output_handler import save_outputs
from src.steganography.securestego_pipeline import (
    extract_message,
    hide_message,
)

# ==================================================
# SECURESTEGO CONFIGURATION
# ==================================================

APP_VERSION = "1.0"

MAX_SIDECAR_FILE_BYTES = 34 * 1024 * 1024
SUPPORTED_IMAGE_FORMATS = ["png", "bmp", "tif", "tiff"]

OUTPUT_SESSION_KEYS = (
    "stego_image_bytes",
    "stego_sidecar_bytes",
    "stego_image_name",
    "stego_sidecar_name",
)


# ==================================================
# STRICT SIDECAR JSON VALIDATION
# ==================================================


def _reject_duplicate_json_keys(pairs):
    """Reject duplicate keys in JSON objects."""

    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON keys are not allowed.")

        result[key] = value

    return result


def parse_sidecar_json(sidecar_bytes: bytes) -> dict:
    """
    Safely parse a SecureStego sidecar.

    Checks file size before JSON parsing, rejects duplicate
    keys and requires a top-level JSON object.
    """

    if not isinstance(sidecar_bytes, bytes):
        raise TypeError("Sidecar data must be bytes.")

    if len(sidecar_bytes) > MAX_SIDECAR_FILE_BYTES:
        raise ValueError("Sidecar file exceeds the allowed size.")

    try:
        sidecar_data = json.loads(
            sidecar_bytes.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
        )

    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ValueError("Invalid sidecar JSON.") from None

    if not isinstance(sidecar_data, dict):
        raise ValueError("Sidecar JSON must contain an object.")

    return sidecar_data


# ==================================================
# HELPER FUNCTIONS
# ==================================================


def clear_sender_outputs():
    """Remove previously generated sender files."""

    for key in OUTPUT_SESSION_KEYS:
        st.session_state.pop(key, None)


def format_file_size(size_bytes: int) -> str:
    """Format file size for display."""

    if size_bytes < 1024:
        return f"{size_bytes} B"

    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.2f} KB"

    return f"{size_bytes / (1024 * 1024):.2f} MB"


def display_upload_information(uploaded_file, label: str):
    """Display basic information about an uploaded file."""

    if uploaded_file is None:
        return

    st.caption(
        f"{label}: {uploaded_file.name} | {format_file_size(uploaded_file.size)}"
    )


class CachedUpload:
    """Lightweight wrapper to preserve uploaded files across tab switches."""

    def __init__(self, name: str, data: bytes):
        self.name = name
        self._data = data
        self.size = len(data)

    def getvalue(self) -> bytes:
        return self._data


def persist_upload(uploaded_file, cache_key: str):
    """Store newly uploaded file in session_state or return cached file."""

    if uploaded_file is not None:
        cached = CachedUpload(uploaded_file.name, uploaded_file.getvalue())
        st.session_state[cache_key] = cached
        return cached

    return st.session_state.get(cache_key)


def restore_text_state(widget_key: str, cache_key: str):
    """Restore a text widget value from session_state after tab switch."""

    if widget_key not in st.session_state and cache_key in st.session_state:
        st.session_state[widget_key] = st.session_state[cache_key]


def render_wordmark_html(palette: list[str], extra_class: str = "") -> str:
    """Render the 11-color SecureStego wordmark."""

    letters = "SecureStego"
    spans = "".join(
        f'<span style="color:{color};">{ch}</span>'
        for ch, color in zip(letters, palette)
    )
    cls = f"wm {extra_class}".strip()
    return f'<div class="{cls}" aria-label="SecureStego">{spans}</div>'


def get_image_metadata(uploaded_file) -> tuple[int, int, int, str] | None:
    """Read image dimensions, estimated capacity in bytes, and thumbnail data URI."""

    if uploaded_file is None:
        return None

    try:
        raw_bytes = uploaded_file.getvalue()
        with Image.open(io.BytesIO(raw_bytes)) as img:
            width, height = img.size
            cap_bytes = (width * height * 3) // 8
            thumb = img.copy()
            thumb.thumbnail((224, 152))
            buf = io.BytesIO()
            thumb.convert("RGB").save(buf, format="PNG")
            b64 = base64.b64encode(buf.getvalue()).decode("ascii")
            return width, height, cap_bytes, f"data:image/png;base64,{b64}"
    except Exception:
        return None


# ==================================================
# PAGE CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="SecureStego",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ==================================================
# CUSTOM FRONTEND STYLING (MATCHES SECURESTEGO.HTML)
# ==================================================

SIDE_PALETTE = [
    "#FFE066",
    "#FFB3C7",
    "#A5F3C0",
    "#8EDBFF",
    "#FFC48A",
    "#D0B8FF",
    "#7CF0D6",
    "#FF8A8A",
    "#D4F58A",
    "#FFFFFF",
    "#B8C0FF",
]

MAIN_DARK_PALETTE = [
    "#FF7AA8",
    "#FF9E6B",
    "#FFD166",
    "#7BE08A",
    "#4FE3CF",
    "#6CC4FF",
    "#9FA8FF",
    "#D69BFF",
    "#FF7B7B",
    "#D2A98F",
    "#A8C7FF",
]

CUSTOM_CSS = (
    '<link rel="preconnect" href="https://fonts.googleapis.com">'
    '<link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@500;700;800&family=Figtree:wght@400;500;600&display=swap" rel="stylesheet">'
    "<style>"
    ":root{--side:#7E4270;--side-active:#5E2F53;--page:#2B2533;--card:#382F44;--ink:#F4EEFA;--muted:#BDB1CC;--line:#4D4260;--field:#2F2839;--accent:#C58BEA;--accent-2:#A55BD0;--ok:#6FD39A;--track:#4D4260;}"
    "html,body,[data-testid='stAppViewContainer'],.stApp{background-color:var(--page)!important;color:var(--ink)!important;font-family:'Figtree',system-ui,-apple-system,'Segoe UI',sans-serif!important;}"
    "#MainMenu,footer,[data-testid='stToolbar'],[data-testid='stDecoration'],header[data-testid='stHeader']{display:none!important;}"
    "[data-testid='stMainBlockContainer'],.block-container{padding:20px clamp(16px,3.5vw,44px) 14px!important;max-width:100%!important;}"
    "section[data-testid='stSidebar']{background-color:var(--side)!important;width:248px!important;min-width:248px!important;max-width:248px!important;border-right:none!important;}"
    "section[data-testid='stSidebar']>div:first-child,[data-testid='stSidebarContent']{padding:22px 16px 16px!important;display:flex!important;flex-direction:column!important;min-height:100vh!important;background-color:var(--side)!important;}"
    "[data-testid='stSidebarCollapseButton']{display:none!important;}"
    ".ss-brand{display:flex;flex-direction:column;align-items:center;gap:10px;margin-bottom:20px;}"
    ".ss-brand svg{width:52px;height:52px;}"
    ".wm{font-family:'Bricolage Grotesque','Figtree',system-ui,sans-serif!important;font-weight:800!important;line-height:1!important;letter-spacing:-0.01em!important;white-space:nowrap!important;}"
    ".ss-brand .wm{font-size:25px!important;}"
    "section[data-testid='stSidebar'] .stButton>button,section[data-testid='stSidebar'] button[data-testid='stBaseButton-secondary'],section[data-testid='stSidebar'] button[data-testid='stBaseButton-primary']{width:100%!important;justify-content:flex-start!important;text-align:left!important;border:none!important;border-radius:12px!important;padding:12px 16px!important;font-family:'Figtree',system-ui,sans-serif!important;font-weight:600!important;font-size:15px!important;color:#FFFFFF!important;background:transparent!important;opacity:0.85!important;box-shadow:none!important;}"
    "section[data-testid='stSidebar'] .stButton>button:hover{background:rgba(255,255,255,0.12)!important;opacity:1!important;}"
    "section[data-testid='stSidebar'] .stButton>button[kind='primary'],section[data-testid='stSidebar'] button[data-testid='stBaseButton-primary']{background:var(--side-active)!important;opacity:1!important;}"
    ".ss-foot-s{position:fixed;bottom:20px;left:16px;width:216px;z-index:10;border-top:1px solid rgba(255,255,255,0.35);padding-top:12px;font-size:13px;font-weight:600;color:#FFFFFF;display:flex;gap:10px;align-items:center;line-height:1.35;}"
    ".ss-dot{width:9px;height:9px;border-radius:50%;background:#7CF0A8;flex:none;display:inline-block;}"
    ".ss-header{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;border-bottom:1px solid rgba(244,238,250,0.22);padding-bottom:14px;margin-bottom:16px;flex-wrap:wrap;}"
    ".ss-pill{display:inline-flex;gap:8px;align-items:center;background:var(--card);color:var(--ink);border-radius:99px;padding:4px 13px;font-size:12px;font-weight:600;margin-bottom:8px;}"
    ".ss-header .wm{font-size:clamp(36px,4.5vw,56px)!important;}"
    ".ss-header p{margin:4px 0 0;font-size:17px;color:var(--ink);}"
    ".ss-shield{width:76px;height:76px;flex:none;}"
    ".ss-section-title{font-family:'Bricolage Grotesque','Figtree',sans-serif;font-weight:700;font-size:26px;line-height:1.15;margin:0;color:var(--ink);}"
    ".ss-section-sub{margin:4px 0 14px;color:var(--muted);font-size:15px;}"
    "div[data-testid='stVerticalBlockBorderWrapper']{background-color:var(--card)!important;border:none!important;border-radius:18px!important;padding:18px!important;box-shadow:0 2px 14px rgba(60,30,90,0.12)!important;}[data-testid='stHeaderActionElements']{display:none!important;}"
    ".ss-card-title{font-family:'Bricolage Grotesque','Figtree',sans-serif;font-weight:700;font-size:18px;line-height:1.2;margin:0 0 10px 0;color:var(--ink);}"
    "[data-testid='stFileUploader']>label{display:none!important;}"
    "[data-testid='stFileUploaderDropzone']{border:2px dashed var(--line)!important;background-color:var(--field)!important;border-radius:14px!important;padding:20px 14px!important;color:var(--ink)!important;}"
    "[data-testid='stFileUploaderDropzone']:hover{border-color:var(--accent)!important;}"
    "[data-testid='stFileUploaderDropzoneInstructions'] span,[data-testid='stFileUploaderDropzoneInstructions'] small{color:var(--muted)!important;}"
    "[data-testid='stFileUploaderDropzone'] button{background:var(--card)!important;color:var(--ink)!important;border:1px solid var(--line)!important;border-radius:10px!important;font-weight:600!important;}"
    ".ss-file-row{display:flex;align-items:center;gap:12px;margin-top:10px;padding:8px 10px;background:var(--field);border:1px solid var(--line);border-radius:12px;}"
    ".ss-file-row img{width:96px;height:64px;object-fit:cover;border-radius:8px;flex:none;}"
    ".ss-file-meta{flex:1;min-width:0;}"
    ".ss-file-meta b{display:block;color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:14px;}"
    ".ss-file-meta span{color:var(--muted);font-size:12px;}"
    "[data-testid='stTextArea'] label,[data-testid='stTextInput'] label{color:var(--ink)!important;font-weight:600!important;font-size:15px!important;}"
    "[data-testid='stTextArea'] textarea,[data-testid='stTextInput'] input{background-color:var(--field)!important;color:var(--ink)!important;border:1.5px solid var(--line)!important;border-radius:12px!important;font-family:'Figtree',system-ui,sans-serif!important;font-size:15px!important;}"
    "[data-testid='stTextArea'] textarea::placeholder,[data-testid='stTextInput'] input::placeholder{color:var(--muted)!important;opacity:0.85!important;}"
    "[data-testid='stTextInput'] [data-baseweb='input'],[data-testid='stTextArea'] [data-baseweb='textarea']{background-color:var(--field)!important;border-color:var(--line)!important;border-radius:12px!important;}"
    "[data-testid='stTextInput'] button{color:var(--muted)!important;background:transparent!important;}"
    ".ss-note{display:flex;gap:8px;align-items:center;margin-top:6px;font-size:13px;color:var(--ok);font-weight:500;}"
    ".ss-cap{max-width:760px;margin:16px auto 0 auto;width:100%;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 18px;}"
    ".ss-cap-top{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:12px;}"
    ".ss-cap-label{font-weight:600;font-size:14px;color:var(--ink);}"
    ".ss-bar{width:100%;height:10px;border-radius:999px;background:var(--field);overflow:hidden;}"
    ".ss-bar-fill{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,var(--accent-2),var(--accent));transition:width 0.25s;}"
    ".ss-bar-fill.bad{background:#C62828;}"
    ".ss-cap-out{font-weight:600;font-size:14px;color:var(--ink);text-align:right;}"
    "[data-testid='stMainBlockContainer'] .stButton>button[kind='primary'],[data-testid='stMainBlockContainer'] button[data-testid='stBaseButton-primary'],[data-testid='stMainBlockContainer'] [data-testid='stDownloadButton']>button{background:linear-gradient(180deg,var(--accent-2),var(--accent))!important;color:#FFFFFF!important;font-weight:700!important;font-size:15px!important;padding:12px 32px!important;border-radius:14px!important;border:none!important;box-shadow:0 6px 18px rgba(80,30,120,0.35)!important;}"
    "[data-testid='stMainBlockContainer'] .stButton>button[kind='primary']:disabled,[data-testid='stMainBlockContainer'] button[data-testid='stBaseButton-primary']:disabled{opacity:0.5!important;}"
    ".ss-hint{color:var(--muted);font-size:13px;margin:6px 0 0 0;text-align:center;}"
    ".ss-tech{margin-top:18px;display:flex;gap:10px 28px;flex-wrap:wrap;justify-content:space-between;font-size:13px;font-weight:600;color:var(--muted);border-top:1px solid rgba(244,238,250,0.18);padding-top:12px;}"
    "[data-testid='stCaptionContainer']{color:var(--muted)!important;}"
    "</style>"
)

st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


# ==================================================
# SIDEBAR NAVIGATION
# ==================================================

if "active_tab" not in st.session_state:
    st.session_state["active_tab"] = "sender"

with st.sidebar:
    st.markdown(
        (
            '<div class="ss-brand">'
            '<svg width="52" height="52" viewBox="0 0 64 64" aria-hidden="true">'
            '<path d="M32 4 8 13v17c0 15 10 26 24 30 14-4 24-15 24-30V13z" fill="none" stroke="#fff" stroke-width="4" stroke-linejoin="round"/>'
            '<circle cx="24" cy="26" r="4" fill="#FFE066"/>'
            '<path d="M16 44l11-12 7 8 6-6 8 10z" fill="#fff"/>'
            "</svg>"
            f"{render_wordmark_html(SIDE_PALETTE)}"
            "</div>"
        ),
        unsafe_allow_html=True,
    )

    if st.button(
        "➤  Sender",
        key="nav_sender",
        type="primary" if st.session_state["active_tab"] == "sender" else "secondary",
        use_container_width=True,
    ):
        st.session_state["active_tab"] = "sender"
        st.rerun()

    if st.button(
        "🛡️  Receiver",
        key="nav_receiver",
        type="primary" if st.session_state["active_tab"] == "receiver" else "secondary",
        use_container_width=True,
    ):
        st.session_state["active_tab"] = "receiver"
        st.rerun()

    st.markdown(
        (
            '<div class="ss-foot-s">'
            '<span class="ss-dot"></span>'
            f"<span>Local application<br>v{APP_VERSION}</span>"
            "</div>"
        ),
        unsafe_allow_html=True,
    )


# ==================================================
# MAIN HEADER
# ==================================================

st.markdown(
    (
        '<div class="ss-header">'
        "<div>"
        '<span class="ss-pill"><span class="ss-dot" style="background: var(--ok);"></span>Local &amp; private</span>'
        f"{render_wordmark_html(MAIN_DARK_PALETTE)}"
        "<p>Secure image-based message protection</p>"
        "</div>"
        '<svg class="ss-shield" width="76" height="76" viewBox="0 0 64 64" aria-hidden="true">'
        '<path d="M32 4 8 13v17c0 15 10 26 24 30 14-4 24-15 24-30V13z" fill="#382F44" opacity="0.55" stroke="#7E4270" stroke-width="3" stroke-linejoin="round"/>'
        '<rect x="22" y="29" width="20" height="15" rx="3" fill="#7E4270"/>'
        '<path d="M26 29v-4a6 6 0 0 1 12 0v4" fill="none" stroke="#7E4270" stroke-width="3"/>'
        "</svg>"
        "</div>"
    ),
    unsafe_allow_html=True,
)


# ==================================================
# SENDER SECTION
# ==================================================

if st.session_state["active_tab"] == "sender":
    st.markdown(
        (
            '<h2 class="ss-section-title">Hide a message</h2>'
            '<p class="ss-section-sub">Encrypt a message and embed it in an image.</p>'
        ),
        unsafe_allow_html=True,
    )

    col_left, col_right = st.columns(2, gap="medium")

    with col_left:
        with st.container(border=True):
            st.markdown(
                '<h3 class="ss-card-title">Cover image</h3>', unsafe_allow_html=True
            )
            uploaded_cover = st.file_uploader(
                "Choose an image or drag it here",
                type=SUPPORTED_IMAGE_FORMATS,
                key="sender_image",
                help="PNG, BMP or TIFF, up to 20 MP",
            )
            cover_image = persist_upload(uploaded_cover, "_saved_sender_image")

            img_meta = get_image_metadata(cover_image)
            if cover_image is not None and img_meta is not None:
                w, h, _, thumb_uri = img_meta
                ext = Path(cover_image.name).suffix.lstrip(".").upper()
                st.markdown(
                    (
                        '<div class="ss-file-row">'
                        f'<img src="{thumb_uri}" alt="Cover image preview"/>'
                        '<div class="ss-file-meta">'
                        f"<b>{cover_image.name}</b>"
                        f"<span>{w} × {h} · {ext} · {format_file_size(cover_image.size)}</span>"
                        "</div>"
                        "</div>"
                    ),
                    unsafe_allow_html=True,
                )
            elif cover_image is not None:
                display_upload_information(cover_image, "Selected image")

    with col_right:
        with st.container(border=True):
            st.markdown(
                '<h3 class="ss-card-title">Secret message</h3>', unsafe_allow_html=True
            )
            restore_text_state("sender_message", "_saved_sender_message")
            message = st.text_area(
                "Secret message",
                placeholder="Write your message here…",
                height=105,
                key="sender_message",
                label_visibility="collapsed",
                help="Your original message is preserved without trimming whitespace.",
            )
            st.session_state["_saved_sender_message"] = message

            restore_text_state("sender_password", "_saved_sender_password")
            sender_password = st.text_input(
                "Password",
                type="password",
                key="sender_password",
                placeholder="Enter encryption password",
                help="Remember this password. It is required by the receiver.",
            )
            st.session_state["_saved_sender_password"] = sender_password

            st.markdown(
                (
                    '<div class="ss-note">'
                    '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor">'
                    '<path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5zm-1.2 14L7 12.2l1.4-1.4 2.4 2.4 4.8-4.8L17 9.8z"/>'
                    "</svg>"
                    "Your message is encrypted before embedding."
                    "</div>"
                ),
                unsafe_allow_html=True,
            )

    # Capacity bar (tracks uploaded cover image size against 200 MB limit)
    max_image_bytes = 200 * 1024 * 1024
    if cover_image is None:
        bar_pct = 0.0
        bar_bad_cls = ""
        cap_text = "0 MB / 200 MB"
    else:
        raw_pct = (cover_image.size / max_image_bytes) * 100.0
        bar_pct = min(100.0, max(2.0, raw_pct)) if cover_image.size > 0 else 0.0
        is_over = cover_image.size > max_image_bytes
        bar_bad_cls = " bad" if is_over else ""
        cap_text = f"{format_file_size(cover_image.size)} / 200 MB"

    st.markdown(
        (
            '<div class="ss-cap">'
            '<div class="ss-cap-top">'
            '<span class="ss-cap-label">Image capacity</span>'
            f'<output class="ss-cap-out">{cap_text}</output>'
            "</div>"
            '<div class="ss-bar">'
            f'<i class="ss-bar-fill{bar_bad_cls}" style="width: {bar_pct:.1f}%;"></i>'
            "</div>"
            "</div>"
        ),
        unsafe_allow_html=True,
    )

    st.markdown('<div style="height:12px;"></div>', unsafe_allow_html=True)

    _, btn_col, _ = st.columns([1.35, 1, 1.35])
    with btn_col:
        encrypt_clicked = st.button(
            "Encrypt & hide message",
            key="hide_button",
            type="primary",
            use_container_width=True,
        )
    st.markdown(
        '<p class="ss-hint">Download both the stego image and matching JSON sidecar.</p>',
        unsafe_allow_html=True,
    )

    if encrypt_clicked:
        # Never retain stale outputs after a new attempt.
        clear_sender_outputs()

        if cover_image is None:
            st.error("Please upload a cover image.")

        elif not message.strip():
            st.error("Please enter a non-empty secret message.")

        elif not sender_password:
            st.error("Please enter an encryption password.")

        else:
            try:
                with st.spinner("Encrypting message and embedding encrypted data..."):
                    suffix = Path(cover_image.name).suffix.lower()

                    with tempfile.TemporaryDirectory() as temp_dir:
                        temp_path = Path(temp_dir)

                        input_path = temp_path / f"cover{suffix}"

                        output_path = temp_path / f"securestego_output{suffix}"

                        input_path.write_bytes(cover_image.getvalue())

                        # Existing cryptographic backend.
                        stego_image, sidecar = hide_message(
                            input_path,
                            message,
                            sender_password,
                        )

                        image_path, sidecar_path = save_outputs(
                            stego_image,
                            sidecar,
                            output_path,
                        )

                        # Preserve generated files across reruns.
                        st.session_state["stego_image_bytes"] = image_path.read_bytes()

                        st.session_state["stego_sidecar_bytes"] = (
                            sidecar_path.read_bytes()
                        )

                        st.session_state["stego_image_name"] = image_path.name

                        st.session_state["stego_sidecar_name"] = sidecar_path.name

                st.success("Encryption and message embedding completed successfully.")

            except ValueError as exc:
                if str(exc) == "Payload exceeds image capacity.":
                    st.error(
                        "Insufficient image capacity. "
                        "Choose a larger image or a shorter message."
                    )

                else:
                    st.error(
                        "Encryption could not be completed. "
                        "Please verify your inputs and image."
                    )

            except Exception:
                st.error(
                    "An unexpected processing error occurred. "
                    "Your message could not be encrypted."
                )

    # --------------------------------------------------
    # SENDER DOWNLOAD AREA
    # --------------------------------------------------

    if "stego_image_bytes" in st.session_state:
        st.markdown('<div style="height:12px;"></div>', unsafe_allow_html=True)
        with st.container(border=True):
            st.markdown(
                '<h3 class="ss-card-title">Encryption successful</h3>',
                unsafe_allow_html=True,
            )
            st.success("Your encrypted message is now embedded in the image.")
            st.warning(
                "Download BOTH files. The matching image and sidecar "
                "JSON are required for successful recovery."
            )

            download_col1, download_col2 = st.columns(2, gap="medium")

            with download_col1:
                st.markdown("**1. Stego Image**")
                st.caption(st.session_state["stego_image_name"])
                st.download_button(
                    label="⬇️ Download Image",
                    data=st.session_state["stego_image_bytes"],
                    file_name=st.session_state["stego_image_name"],
                    mime="application/octet-stream",
                    key="download_stego_image",
                    use_container_width=True,
                )

            with download_col2:
                st.markdown("**2. Sidecar JSON**")
                st.caption(st.session_state["stego_sidecar_name"])
                st.download_button(
                    label="⬇️ Download Sidecar",
                    data=st.session_state["stego_sidecar_bytes"],
                    file_name=st.session_state["stego_sidecar_name"],
                    mime="application/json",
                    key="download_stego_sidecar",
                    use_container_width=True,
                )


# ==================================================
# RECEIVER SECTION
# ==================================================

else:
    st.markdown(
        (
            '<h2 class="ss-section-title">Reveal a message</h2>'
            '<p class="ss-section-sub">Choose the stego image, its JSON sidecar and the password.</p>'
        ),
        unsafe_allow_html=True,
    )

    r_col_left, r_col_right = st.columns(2, gap="medium")

    with r_col_left:
        with st.container(border=True):
            st.markdown(
                '<h3 class="ss-card-title">Stego image</h3>', unsafe_allow_html=True
            )
            uploaded_stego = st.file_uploader(
                "Upload SecureStego Image",
                type=SUPPORTED_IMAGE_FORMATS,
                key="receiver_image",
                help="Upload the image received from the sender.",
            )
            stego_image = persist_upload(uploaded_stego, "_saved_receiver_image")
            recv_img_meta = get_image_metadata(stego_image)
            if stego_image is not None and recv_img_meta is not None:
                rw, rh, _, r_thumb_uri = recv_img_meta
                rext = Path(stego_image.name).suffix.lstrip(".").upper()
                st.markdown(
                    (
                        '<div class="ss-file-row">'
                        f'<img src="{r_thumb_uri}" alt="Stego image preview"/>'
                        '<div class="ss-file-meta">'
                        f"<b>{stego_image.name}</b>"
                        f"<span>{rw} × {rh} · {rext} · {format_file_size(stego_image.size)}</span>"
                        "</div>"
                        "</div>"
                    ),
                    unsafe_allow_html=True,
                )
            elif stego_image is not None:
                display_upload_information(stego_image, "Stego image")

            st.markdown(
                '<h3 class="ss-card-title" style="margin-top:14px;">JSON sidecar</h3>',
                unsafe_allow_html=True,
            )
            uploaded_sidecar = st.file_uploader(
                "Upload Matching Sidecar JSON",
                type=["json"],
                key="receiver_sidecar",
                help="Select the matching .securestego.json file.",
            )
            sidecar_file = persist_upload(uploaded_sidecar, "_saved_receiver_sidecar")
            if sidecar_file is not None:
                st.markdown(
                    (
                        '<div class="ss-file-row">'
                        '<div style="width:44px;height:44px;border-radius:10px;background:var(--card);border:1px solid var(--line);display:flex;align-items:center;justify-content:center;font-weight:700;font-size:12px;color:var(--accent);flex:none;">JSON</div>'
                        '<div class="ss-file-meta">'
                        f"<b>{sidecar_file.name}</b>"
                        f"<span>Sidecar JSON · {format_file_size(sidecar_file.size)}</span>"
                        "</div>"
                        "</div>"
                    ),
                    unsafe_allow_html=True,
                )

            st.caption(
                "Maximum sidecar file size: 34 MiB. "
                "The application checks this limit before JSON parsing."
            )

    with r_col_right, st.container(border=True):
        st.markdown('<h3 class="ss-card-title">Password</h3>', unsafe_allow_html=True)
        restore_text_state("receiver_password", "_saved_receiver_password")
        receiver_password = st.text_input(
            "Decryption password",
            type="password",
            key="receiver_password",
            placeholder="Enter the password",
            label_visibility="collapsed",
            help="Enter the same password used by the sender.",
        )
        st.session_state["_saved_receiver_password"] = receiver_password

        st.markdown('<div style="height:14px;"></div>', unsafe_allow_html=True)
        extract_clicked = st.button(
            "Reveal message",
            key="extract_button",
            type="primary",
            use_container_width=True,
        )

    if extract_clicked:
        # Remove an earlier result before a new attempt.
        st.session_state.pop("recovered_message", None)

        if stego_image is None:
            st.error("Please upload the SecureStego image.")

        elif sidecar_file is None:
            st.error("Please upload the matching sidecar JSON.")

        elif not receiver_password:
            st.error("Please enter the decryption password.")

        else:
            try:
                with st.spinner(
                    "Validating files, authenticating metadata "
                    "and extracting the message..."
                ):
                    suffix = Path(stego_image.name).suffix.lower()

                    with tempfile.TemporaryDirectory() as temp_dir:
                        temp_path = Path(temp_dir)

                        image_path = temp_path / f"received{suffix}"

                        image_path.write_bytes(stego_image.getvalue())

                        # Check size and parse strictly.
                        sidecar_data = parse_sidecar_json(sidecar_file.getvalue())

                        # Existing cryptographic backend.
                        recovered_message = extract_message(
                            image_path,
                            sidecar_data,
                            receiver_password,
                        )

                st.session_state["recovered_message"] = recovered_message

                st.success("Image verification and message recovery successful.")

            except Exception:
                # Do not reveal which authentication check failed.
                st.error(
                    "Message recovery failed. Please verify that "
                    "the image, sidecar and password are correct."
                )

    # --------------------------------------------------
    # RECOVERED MESSAGE AREA
    # --------------------------------------------------

    if "recovered_message" in st.session_state:
        st.markdown('<div style="height:12px;"></div>', unsafe_allow_html=True)
        with st.container(border=True):
            st.markdown(
                '<h3 class="ss-card-title">Recovered secret message</h3>',
                unsafe_allow_html=True,
            )
            st.success(
                "The original message was successfully authenticated and recovered."
            )
            st.text_area(
                "Original message",
                value=st.session_state["recovered_message"],
                height=160,
                disabled=True,
                key="recovered_message_display",
            )
            st.caption(
                "The recovered message is displayed locally in this application."
            )


# ==================================================
# FOOTER
# ==================================================

st.markdown(
    (
        '<div class="ss-tech">'
        "<span>AES-256-GCM · Argon2id · HKDF-SHA256 · Pixel locator sequence</span>"
        f"<span>SecureStego · Version {APP_VERSION}</span>"
        "</div>"
    ),
    unsafe_allow_html=True,
)
