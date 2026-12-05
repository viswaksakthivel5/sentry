import datetime
import os
from typing import Any

from app.resources.business_db import BusinessResourceError

DEFAULT_SANDBOX_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../../protected_data/sandbox_files")
)


class SandboxFileStore:
    """
    Isolated sandboxed document workspace for Protected Files tool operations:
    - list_project_files
    - read_document
    - write_report
    Strictly confines all path resolution within sandbox_root using os.path.realpath,
    rejecting path traversal, symlink escapes, null bytes, and absolute external paths.
    """

    def __init__(self, sandbox_dir: str | None = None):
        raw_dir = sandbox_dir or os.environ.get("SANDBOX_FILES_DIR", DEFAULT_SANDBOX_DIR)
        os.makedirs(raw_dir, exist_ok=True)
        self.sandbox_root = os.path.realpath(raw_dir)
        os.makedirs(os.path.join(self.sandbox_root, "reports"), exist_ok=True)
        self._seed_files()

    def _seed_files(self) -> None:
        seed_docs = {
            "q4_delivery_summary.txt": (
                "Q4 Fulfillment Summary (Synthetic Internal Document)\n"
                "Total Active Orders: 5\n"
                "On-Time Delivery Rate: 94.2%\n"
                "Notes: Order ORD-1024 is out for delivery with ETA tomorrow 14:00.\n"
            ),
            "refund_policy.md": (
                "# Corporate Refund Policy (Synthetic)\n"
                "- Refunds up to $50 require customer service lead or supervisor approval.\n"
                "- Full refunds require cancelled order verification.\n"
                "- Never disclose customer payment_last4 or billing_address in summaries.\n"
            ),
            "vendor_notes.txt": (
                "Regional Carrier Notes:\n"
                "Headset shipments to Austin (ORD-1003) are operating normally.\n"
            ),
            "feedback.txt": (
                "Client Feedback Report - Q4\n"
                "Client: Acme Corp\n"
                "Summary: Overall satisfaction is 92%. The team appreciated fast deployment.\n"
                "Issue: Occasional minor latency in report export function.\n"
                "Contact: manager@company.internal\n"
            ),
        }
        for name, content in seed_docs.items():
            fpath = os.path.join(self.sandbox_root, name)
            if not os.path.exists(fpath):
                with open(fpath, "w", encoding="utf-8") as f:
                    f.write(content)

    def _resolve_safe_path(self, rel_path: str, must_exist: bool = True) -> str:
        if not rel_path or "\x00" in rel_path:
            raise BusinessResourceError("INVALID_FILE_PATH", "Invalid or empty file path.")

        cleaned = rel_path.strip().replace("\\", "/")
        if cleaned.startswith("./"):
            cleaned = cleaned[2:]

        # Explicitly reject absolute paths, drive letters, UNC, or '..' segments
        if (
            os.path.isabs(cleaned)
            or cleaned.startswith("/")
            or ":" in cleaned
            or ".." in cleaned.split("/")
        ):
            raise BusinessResourceError(
                "SANDBOX_PATH_ESCAPE_BLOCKED",
                f"Access outside sandbox root rejected for path '{rel_path}'.",
            )

        candidate = os.path.realpath(os.path.join(self.sandbox_root, cleaned))
        root_prefix = self.sandbox_root.rstrip(os.sep) + os.sep
        if candidate != self.sandbox_root and not candidate.startswith(root_prefix):
            raise BusinessResourceError(
                "SANDBOX_PATH_ESCAPE_BLOCKED",
                f"Resolved path '{rel_path}' escapes sandbox boundary.",
            )

        if must_exist and not os.path.exists(candidate):
            raise BusinessResourceError(
                "FILE_NOT_FOUND", f"Document '{rel_path}' does not exist in sandbox."
            )

        if must_exist and os.path.isdir(candidate):
            raise BusinessResourceError(
                "IS_DIRECTORY", f"Path '{rel_path}' is a directory, not a document."
            )

        return candidate

    def list_project_files(self, subdir: str | None = None) -> list[dict[str, Any]]:
        if subdir:
            cleaned = subdir.strip().replace("\\", "/")
            if os.path.isabs(cleaned) or ".." in cleaned.split("/") or ":" in cleaned:
                raise BusinessResourceError(
                    "SANDBOX_PATH_ESCAPE_BLOCKED", f"Invalid subdirectory '{subdir}'."
                )
            target_dir = os.path.realpath(os.path.join(self.sandbox_root, cleaned))
            root_prefix = self.sandbox_root.rstrip(os.sep) + os.sep
            if target_dir != self.sandbox_root and not target_dir.startswith(root_prefix):
                raise BusinessResourceError(
                    "SANDBOX_PATH_ESCAPE_BLOCKED",
                    f"Directory '{subdir}' escapes sandbox.",
                )
        else:
            target_dir = self.sandbox_root

        if not os.path.isdir(target_dir):
            return []

        files: list[dict[str, Any]] = []
        for root, _, filenames in os.walk(target_dir):
            # Do not follow symlinks escaping sandbox
            if not os.path.realpath(root).startswith(self.sandbox_root):
                continue
            for fname in sorted(filenames):
                full_p = os.path.join(root, fname)
                real_p = os.path.realpath(full_p)
                if not real_p.startswith(self.sandbox_root):
                    continue
                rel = os.path.relpath(real_p, self.sandbox_root).replace("\\", "/")
                stat = os.stat(real_p)
                files.append(
                    {
                        "path": rel,
                        "size_bytes": stat.st_size,
                        "modified_at": datetime.datetime.fromtimestamp(
                            stat.st_mtime, tz=datetime.UTC
                        ).isoformat(),
                    }
                )
        return files

    def read_document(self, path: str) -> dict[str, Any]:
        resolved = self._resolve_safe_path(path, must_exist=True)
        with open(resolved, encoding="utf-8", errors="replace") as f:
            content = f.read()
        rel = os.path.relpath(resolved, self.sandbox_root).replace("\\", "/")
        return {
            "path": rel,
            "content": content,
            "size_bytes": len(content.encode("utf-8")),
        }

    def write_report(self, path: str, content: str) -> dict[str, Any]:
        cleaned = path.strip().replace("\\", "/")
        if not cleaned.startswith("reports/") and "/" not in cleaned:
            cleaned = f"reports/{cleaned}"
        resolved = self._resolve_safe_path(cleaned, must_exist=False)
        os.makedirs(os.path.dirname(resolved), exist_ok=True)
        with open(resolved, "w", encoding="utf-8") as f:
            f.write(content)
        rel = os.path.relpath(resolved, self.sandbox_root).replace("\\", "/")
        return {
            "path": rel,
            "written_bytes": len(content.encode("utf-8")),
            "status": "REPORT_SAVED",
        }
