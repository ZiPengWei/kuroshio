import { useEffect, useRef } from "react";
import { Compartment, EditorState } from "@codemirror/state";
import {
  drawSelection,
  EditorView,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
} from "@codemirror/view";
import { defaultKeymap, history, historyKeymap, indentWithTab } from "@codemirror/commands";
import { bracketMatching, indentOnInput, syntaxHighlighting, defaultHighlightStyle } from "@codemirror/language";
import { yaml } from "@codemirror/lang-yaml";
import { javascript } from "@codemirror/lang-javascript";
import { oneDark } from "@codemirror/theme-one-dark";

interface CodeEditorProps {
  value: string;
  language: "yaml" | "javascript";
  dark: boolean;
  readOnly?: boolean;
  minHeight?: string;
  onChange?: (val: string) => void;
}

const lightTheme = EditorView.theme({
  "&": {
    backgroundColor: "rgba(255, 255, 255, 0.72)",
    color: "#0F172A",
    fontSize: "12.5px",
  },
  ".cm-gutters": {
    backgroundColor: "rgba(15, 23, 42, 0.04)",
    color: "#64748B",
    borderRight: "1px solid rgba(15, 23, 42, 0.08)",
  },
  ".cm-activeLine": { backgroundColor: "rgba(79, 70, 229, 0.06)" },
  ".cm-activeLineGutter": { backgroundColor: "rgba(79, 70, 229, 0.10)" },
});

const baseLayout = EditorView.theme({
  "&": {
    fontFamily: '"JetBrains Mono", "SFMono-Regular", Menlo, Monaco, Consolas, monospace',
    fontSize: "12.5px",
    height: "100%",
    minHeight: "100%",
    borderRadius: "12px",
    overflow: "hidden",
  },
  ".cm-scroller": { overflow: "auto", minHeight: "100%" },
  ".cm-content": { padding: "10px 0", minHeight: "100%" },
});

export function CodeEditor({
  value,
  language,
  dark,
  readOnly = false,
  minHeight = "300px",
  onChange,
}: CodeEditorProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const langComp = useRef(new Compartment());
  const themeComp = useRef(new Compartment());
  const readOnlyComp = useRef(new Compartment());
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;

  useEffect(() => {
    if (!hostRef.current) return;
    const state = EditorState.create({
      doc: value,
      extensions: [
        lineNumbers(),
        highlightActiveLineGutter(),
        highlightActiveLine(),
        drawSelection(),
        history(),
        indentOnInput(),
        bracketMatching(),
        keymap.of([indentWithTab, ...defaultKeymap, ...historyKeymap]),
        baseLayout,
        langComp.current.of(language === "yaml" ? yaml() : javascript()),
        themeComp.current.of(dark ? oneDark : [syntaxHighlighting(defaultHighlightStyle), lightTheme]),
        readOnlyComp.current.of(EditorState.readOnly.of(readOnly)),
        EditorView.updateListener.of((update) => {
          if (update.docChanged && onChangeRef.current) {
            onChangeRef.current(update.state.doc.toString());
          }
        }),
      ],
    });
    const view = new EditorView({ state, parent: hostRef.current });
    viewRef.current = view;
    return () => {
      view.destroy();
      viewRef.current = null;
    };
  }, []);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: langComp.current.reconfigure(language === "yaml" ? yaml() : javascript()),
    });
  }, [language]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: themeComp.current.reconfigure(
        dark ? oneDark : [syntaxHighlighting(defaultHighlightStyle), lightTheme],
      ),
    });
  }, [dark]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: readOnlyComp.current.reconfigure(EditorState.readOnly.of(readOnly)),
    });
  }, [readOnly]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const cur = view.state.doc.toString();
    if (value !== cur) {
      view.dispatch({
        changes: { from: 0, to: cur.length, insert: value },
      });
    }
  }, [value]);

  return (
    <div
      ref={hostRef}
      style={{
        height: minHeight,
        border: "1px solid var(--border-strong)",
        borderRadius: "12px",
        overflow: "hidden",
      }}
    />
  );
}
