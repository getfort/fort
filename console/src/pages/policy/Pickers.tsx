import { type ChangeEvent, useEffect, useRef } from "react";

import { Button, Icon } from "../../design/index.js";
import type { Candidate } from "./flow.js";

/** The limit of the folder picker, stated on the page (owner, PR #176: `Decision: M22f 1(a)`). */
function Limit() {
  return (
    <p className="policy-start__limit">
      A browser can't see shortcuts or empty folders. <code>fort policy validate</code> runs every check.
    </p>
  );
}

/** "Choose folder…" and "Choose .tar…" (design/17 §3.6's two sources). */
export function Pickers(props: { readonly onFolder: (files: File[]) => void; readonly onTar: (file: File) => void; readonly compact?: boolean }) {
  const folder = useRef<HTMLInputElement>(null);
  const tar = useRef<HTMLInputElement>(null);
  useEffect(() => {
    // React has no prop for the directory picker.
    if (folder.current) folder.current.webkitdirectory = true;
  }, []);
  const take = (e: ChangeEvent<HTMLInputElement>, then: (files: File[]) => void) => {
    const files = Array.from(e.target.files ?? []);
    e.target.value = "";
    if (files.length > 0) then(files);
  };
  return (
    <div className="policy-pickers">
      <input
        ref={folder}
        type="file"
        className="visually-hidden"
        aria-label="Policy folder"
        tabIndex={-1}
        onChange={(e) => {
          take(e, props.onFolder);
        }}
      />
      <input
        ref={tar}
        type="file"
        accept=".tar,application/x-tar"
        className="visually-hidden"
        aria-label="Bundle .tar"
        tabIndex={-1}
        onChange={(e) => {
          take(e, (files) => {
            const [file] = files;
            if (file) props.onTar(file);
          });
        }}
      />
      <Button variant={props.compact ? "secondary" : "primary"} icon={<Icon name="projects" />} onClick={() => folder.current?.click()}>
        Choose folder…
      </Button>
      <Button icon={<Icon name="file" />} onClick={() => tar.current?.click()}>
        Choose .tar…
      </Button>
    </div>
  );
}

/** The empty state: what the page does, the two pickers and the CLI equivalent. */
export function Start(props: { readonly onFolder: (files: File[]) => void; readonly onTar: (file: File) => void }) {
  return (
    <section className="fort-card policy-start">
      <div className="fort-card__body">
        <h2>Review a change</h2>
        <p className="policy-muted">
          Pick your policy repository's folder, or a bundle <code>.tar</code> written by <code>fort</code>. The console packs it exactly as{" "}
          <code>fort</code> does, then Fort validates it and shows what would change before anything is applied.
        </p>
        <Pickers onFolder={props.onFolder} onTar={props.onTar} />
        <p className="policy-start__cli">
          From a terminal: <code>fort policy diff --to &lt;dir&gt;</code>, then <code>fort apply &lt;dir&gt;</code>.
        </p>
        <Limit />
      </div>
    </section>
  );
}

const size = (n: number) => (n < 1024 ? `${n} B` : `${(n / 1024).toFixed(1)} KiB`);

/** Owner decision 1(a): every file to be uploaded is listed before anything is sent. */
export function UploadList({ cand, onSend }: { readonly cand: Candidate; readonly onSend: () => void }) {
  const files = cand.files ?? [];
  const bytes = (text: string) => new TextEncoder().encode(text).length;
  return (
    <section className="fort-card policy-upload">
      <header className="fort-card__head">
        <h2 className="fort-card__title">Files to send</h2>
        <span className="fort-card__subtitle">
          {cand.files === undefined ? `${size(cand.tar.length)} tar, not readable here` : `${files.length} ${files.length === 1 ? "file" : "files"} · ${size(cand.tar.length)} bundle`}
        </span>
        <div className="fort-card__action">
          <Button variant="primary" icon={<Icon name="shield" />} onClick={onSend}>
            Validate with Fort
          </Button>
        </div>
      </header>
      <ul className="policy-upload__list" aria-label="Files to send">
        {files.map((f) => (
          <li key={f.path}>
            <span className="policy-upload__path">{f.path}</span>
            <span className="policy-upload__size">{size(bytes(f.content))}</span>
          </li>
        ))}
      </ul>
      <Limit />
    </section>
  );
}
