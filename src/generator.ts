/**
 * Template Builder, Code Emitter, and Encrypted Preview Publisher
 * for the CodePDF ChatGPT Plugin.
 */
import {
  MIN_PASSCODE_LEN,
  createEncryptedSharePayload,
  generateSecurePasscode,
  uploadShareRecord,
} from './crypto';

export interface PluginGenerateSpec {
  library?: string;
  templateSlug?: string;
  documentType?:
    | 'invoice'
    | 'receipt'
    | 'resume'
    | 'certificate'
    | 'report'
    | 'proposal'
    | 'letter'
    | 'custom';
  title?: string;
  subtitle?: string;
  companyName?: string;
  accentColor?: string;
  pageSize?: string;
  orientation?: 'portrait' | 'landscape';
  fields?: Array<{
    name: string;
    label?: string;
    type?: 'string' | 'number' | 'boolean' | 'image' | 'array';
    sampleValue?: string;
  }>;
  table?: {
    headers: string[];
    rows?: string[][];
    arrayFieldName?: string;
  };
  sections?: Array<{
    heading?: string;
    body?: string;
    keyValues?: Array<{ label: string; value: string }>;
  }>;
  footerText?: string;
  fontFamily?: string;
  createPreview?: boolean;
  passcode?: string;
  ttlDays?: number;
}

export interface PluginGenerateResult {
  projectName: string;
  library: string;
  language: string;
  extension: string;
  installCommand: string;
  docsUrl: string;
  customFontSupport?: {
    autoEmbedded: boolean;
    level: 'auto-embedded' | 'manual-or-fallback';
    badgeLabel: string;
    note: string;
  };
  warnings?: string[];
  code: string;
  previewUrl?: string;
  password?: string;
  expiresAt?: string;
  shareInstructions?: string;
  remoteSynced?: boolean;
  project: Record<string, unknown>;
  promptUser: {
    previewQuestion: string;
    shareQuestion: string;
  };
}

const LIBRARY_META: Record<
  string,
  { language: string; extension: string; installCommand: string; docsUrl: string }
> = {
  'react-pdf-renderer': {
    language: 'tsx',
    extension: 'tsx',
    installCommand: 'npm install @react-pdf/renderer react',
    docsUrl: 'https://react-pdf.org',
  },
  'pdf-lib': {
    language: 'typescript',
    extension: 'ts',
    installCommand: 'npm install pdf-lib',
    docsUrl: 'https://pdf-lib.js.org',
  },
  jspdf: {
    language: 'typescript',
    extension: 'ts',
    installCommand: 'npm install jspdf',
    docsUrl: 'https://artskydj.github.io/jsPDF/docs/jsPDF.html',
  },
  html: {
    language: 'html',
    extension: 'html',
    installCommand: 'Open directly in any browser and print to PDF',
    docsUrl: 'https://developer.mozilla.org/en-US/docs/Web/CSS/@page',
  },
  reportlab: {
    language: 'python',
    extension: 'py',
    installCommand: 'pip install reportlab',
    docsUrl: 'https://www.reportlab.com/docs/reportlab-userguide.pdf',
  },
  weasyprint: {
    language: 'python',
    extension: 'py',
    installCommand: 'pip install weasyprint',
    docsUrl: 'https://doc.courtbouillon.org/weasyprint/',
  },
  fpdf2: {
    language: 'python',
    extension: 'py',
    installCommand: 'pip install fpdf2',
    docsUrl: 'https://py-pdf.github.io/fpdf2/',
  },
  questpdf: {
    language: 'csharp',
    extension: 'cs',
    installCommand: 'dotnet add package QuestPDF',
    docsUrl: 'https://www.questpdf.com',
  },
  gofpdf: {
    language: 'go',
    extension: 'go',
    installCommand: 'go get github.com/jung-kurt/gofpdf',
    docsUrl: 'https://pkg.go.dev/github.com/jung-kurt/gofpdf',
  },
  prawn: {
    language: 'ruby',
    extension: 'rb',
    installCommand: 'gem install prawn',
    docsUrl: 'https://prawnpdf.org',
  },
};

export function buildProjectAst(spec: PluginGenerateSpec): Record<string, unknown> {
  const now = new Date().toISOString();
  const docType = spec.documentType || 'invoice';
  const title =
    spec.title ||
    (docType === 'invoice'
      ? 'INVOICE'
      : docType === 'receipt'
        ? 'PAYMENT RECEIPT'
        : docType === 'certificate'
          ? 'CERTIFICATE OF ACHIEVEMENT'
          : docType === 'resume'
            ? 'CURRICULUM VITAE'
            : 'PDF DOCUMENT');
  const subtitle = spec.subtitle || `Prepared via CodePDF · ${now.slice(0, 10)}`;
  const company = spec.companyName || 'Acme Studio';
  const accent = spec.accentColor || '#171717';
  const pageSize = (spec.pageSize || 'A4').toUpperCase();
  const orientation = spec.orientation === 'landscape' ? 'landscape' : 'portrait';
  const library = spec.library || 'react-pdf-renderer';

  const fields =
    spec.fields && spec.fields.length > 0
      ? spec.fields
      : [
          { name: 'clientName', label: 'Client Name', type: 'string' as const, sampleValue: 'Northwind Traders' },
          { name: 'documentId', label: 'Document ID', type: 'string' as const, sampleValue: 'DOC-2026-001' },
          { name: 'totalAmount', label: 'Total Amount', type: 'string' as const, sampleValue: '$1,250.00' },
        ];

  const dataModel = fields.map((f) => ({
    name: f.name,
    label: f.label || f.name,
    type: f.type || 'string',
    sampleValue: f.sampleValue ?? '',
  }));

  const sampleData: Record<string, unknown> = {};
  for (const field of dataModel) {
    sampleData[field.name] = field.sampleValue;
  }

  const inferTextBindings = (text: string): Record<string, unknown> | undefined => {
    if (!text.includes('{{')) return undefined;
    const single = text.match(/^\{\{\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*\}\}$/);
    return {
      content: {
        mode: single ? 'dynamic' : 'expression',
        expression: single ? single[1] : text,
      },
    };
  };

  const components: Record<string, Record<string, unknown>> = {
    root: {
      id: 'root',
      type: 'Document',
      props: { title, creator: 'CodePDF ChatGPT Plugin' },
      style: {},
      children: ['page-1'],
      parent: null,
      label: 'Document',
    },
    'page-1': {
      id: 'page-1',
      type: 'Page',
      props: { size: pageSize, orientation, wrap: true },
      style: { padding: 0, backgroundColor: '#ffffff' },
      children: ['banner-1', 'company-1', 'title-1', 'subtitle-1', 'divider-1'],
      parent: 'root',
      label: 'Page 1',
    },
    'banner-1': {
      id: 'banner-1',
      type: 'View',
      props: {},
      style: { position: 'absolute', top: 0, left: 0, width: 595, height: 88, backgroundColor: accent },
      children: [],
      parent: 'page-1',
      label: 'Header Banner',
    },
    'company-1': {
      id: 'company-1',
      type: 'Text',
      props: { content: company },
      ...(inferTextBindings(company) ? { bindings: inferTextBindings(company) } : {}),
      style: { position: 'absolute', top: 20, left: 40, width: 400, fontSize: 10, fontWeight: 'bold', color: '#e5e7eb' },
      children: [],
      parent: 'page-1',
      label: 'Company Name',
    },
    'title-1': {
      id: 'title-1',
      type: 'Text',
      props: { content: title },
      ...(inferTextBindings(title) ? { bindings: inferTextBindings(title) } : {}),
      style: { position: 'absolute', top: 38, left: 40, width: 515, fontSize: 22, fontWeight: 'bold', color: '#ffffff' },
      children: [],
      parent: 'page-1',
      label: 'Title',
    },
    'subtitle-1': {
      id: 'subtitle-1',
      type: 'Text',
      props: { content: subtitle },
      ...(inferTextBindings(subtitle) ? { bindings: inferTextBindings(subtitle) } : {}),
      style: { position: 'absolute', top: 66, left: 40, width: 515, fontSize: 10, color: '#d1d5db' },
      children: [],
      parent: 'page-1',
      label: 'Subtitle',
    },
    'divider-1': {
      id: 'divider-1',
      type: 'HorizontalLine',
      props: { thickness: 1, color: '#e5e7eb', lineStyle: 'solid', length: 515 },
      style: { position: 'absolute', top: 108, left: 40, width: 515 },
      children: [],
      parent: 'page-1',
      label: 'Divider',
    },
  };

  const componentOrder = ['root', 'page-1', 'banner-1', 'company-1', 'title-1', 'subtitle-1', 'divider-1'];
  let y = 128;
  let hasHeaderImage = false;

  fields.slice(0, 8).forEach((f, idx) => {
    if (f.type === 'array' && spec.table?.arrayFieldName === f.name) return;
    const id = `field-${idx + 1}`;
    if (f.type === 'image') {
      const placeInHeader = !hasHeaderImage;
      hasHeaderImage = true;
      components[id] = {
        id,
        type: 'Image',
        props: { src: f.sampleValue || `{{${f.name}}}`, objectFit: 'contain' },
        bindings: { src: { mode: 'dynamic', expression: f.name } },
        style: placeInHeader
          ? { position: 'absolute', top: 16, left: 495, width: 60, height: 56 }
          : { position: 'absolute', top: y, left: 40, width: 120, height: 48 },
        children: [],
        parent: 'page-1',
        label: f.label || f.name,
      };
      (components['page-1'].children as string[]).push(id);
      componentOrder.push(id);
      if (!placeInHeader) y += 56;
      return;
    }
    if (f.type === 'boolean') {
      components[id] = {
        id,
        type: 'Boolean',
        props: {
          checked: f.sampleValue === 'true',
          label: f.label || f.name,
          displayStyle: 'checkbox',
        },
        bindings: { checked: { mode: 'dynamic', expression: f.name } },
        style: { position: 'absolute', top: y, left: 40, width: 515, fontSize: 11, color: '#111827' },
        children: [],
        parent: 'page-1',
        label: f.label || f.name,
      };
      (components['page-1'].children as string[]).push(id);
      componentOrder.push(id);
      y += 22;
      return;
    }
    if (f.type === 'array') {
      components[id] = {
        id,
        type: 'List',
        props: { items: [`{{${f.name}}}`], markerType: 'bullet', dataBinding: f.name },
        bindings: { items: { mode: 'dynamic', expression: `${f.name}[].Value` } },
        style: { position: 'absolute', top: y, left: 40, width: 515, fontSize: 11, color: '#111827' },
        children: [],
        parent: 'page-1',
        label: f.label || f.name,
      };
      (components['page-1'].children as string[]).push(id);
      componentOrder.push(id);
      y += 36;
      return;
    }
    const fieldContent = `${f.label || f.name}: {{${f.name}}}`;
    components[id] = {
      id,
      type: 'Text',
      props: { content: fieldContent },
      bindings: inferTextBindings(fieldContent),
      style: { position: 'absolute', top: y, left: 40, width: 515, fontSize: 11, color: '#111827' },
      children: [],
      parent: 'page-1',
      label: f.label || f.name,
    };
    (components['page-1'].children as string[]).push(id);
    componentOrder.push(id);
    y += 22;
  });

  if (spec.table && spec.table.headers.length > 0) {
    const id = 'table-1';
    components[id] = {
      id,
      type: 'Table',
      props: {
        columns: spec.table.headers.length,
        enableHeader: true,
        headerLabels: spec.table.headers,
        dataMode: spec.table.arrayFieldName ? 'dynamic' : 'static',
        rows: spec.table.rows || [spec.table.headers.map((h) => `Sample ${h}`)],
        dataBinding: spec.table.arrayFieldName || '',
      },
      style: { position: 'absolute', top: y + 10, left: 40, width: 515 },
      children: [],
      parent: 'page-1',
      label: 'Data Table',
    };
    (components['page-1'].children as string[]).push(id);
    componentOrder.push(id);
  }

  return {
    version: '1.0.0',
    projectName: title,
    targetLibrary: library,
    createdAt: now,
    updatedAt: now,
    metadata: {
      title,
      creator: 'CodePDF ChatGPT Plugin',
      defaultPageSize: pageSize,
      defaultOrientation: orientation,
    },
    fonts: [],
    components,
    componentOrder,
    dataModel,
    sampleData,
  };
}

function emitStandaloneFallbackCode(library: string, project: Record<string, unknown>): string {
  const title = String(project.projectName || 'Generated PDF');
  if (library === 'reportlab' || library === 'weasyprint' || library === 'fpdf2') {
    return `from reportlab.pdfgen import canvas\nfrom reportlab.lib.pagesizes import A4\n\ndef generate_pdf(output_path="output.pdf"):\n    c = canvas.Canvas(output_path, pagesize=A4)\n    c.setFont("Helvetica-Bold", 20)\n    c.drawString(40, 780, ${JSON.stringify(title)})\n    c.save()\n\nif __name__ == "__main__":\n    generate_pdf()\n`;
  }
  return `import React from 'react';\nimport { Document, Page, Text, View, StyleSheet } from '@react-pdf/renderer';\n\nconst styles = StyleSheet.create({\n  page: { padding: 40, backgroundColor: '#ffffff' },\n  title: { fontSize: 22, fontWeight: 'bold', marginBottom: 12 },\n});\n\nexport const GeneratedPdf = () => (\n  <Document title={${JSON.stringify(title)}}>\n    <Page size="A4" style={styles.page}>\n      <View><Text style={styles.title}>{${JSON.stringify(title)}}</Text></View>\n    </Page>\n  </Document>\n);\n`;
}

export async function generatePluginResponse(
  spec: PluginGenerateSpec,
  baseUrl: string,
  fetchImpl: typeof fetch = fetch,
  shareApiKey?: string
): Promise<PluginGenerateResult> {
  const normalizedBase = baseUrl.replace(/\/+$/, '');
  const library = spec.library || 'react-pdf-renderer';

  // Prefer delegating to the CodePDF Edge MCP endpoint so all 23 library generators work identically.
  try {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (shareApiKey) headers.Authorization = `Bearer ${shareApiKey}`;
    const rawSpec = spec as unknown as Record<string, unknown>;
    const toolName =
      rawSpec.existingPdftemplate || rawSpec.sourceMode === 'from_existing_code'
        ? 'edit_template'
        : 'create_template';
    const mcpRes = await fetchImpl(`${normalizedBase}/api/mcp`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 'chatgpt-plugin-gen',
        method: 'tools/call',
        params: {
          name: toolName,
          arguments: { ...spec, library },
        },
      }),
    });
    if (mcpRes.ok) {
      const rpc = (await mcpRes.json()) as {
        result?: {
          structuredContent?: PluginGenerateResult;
          content?: Array<{ text: string }>;
        };
      };
      const baseResult =
        rpc.result?.structuredContent ??
        (rpc.result?.content?.[0]?.text
          ? (JSON.parse(rpc.result.content[0].text) as PluginGenerateResult)
          : undefined);
      if (baseResult) {
        if (spec.createPreview === true && baseResult.project) {
          const shareRes = await fetchImpl(`${normalizedBase}/api/mcp`, {
            method: 'POST',
            headers,
            body: JSON.stringify({
              jsonrpc: '2.0',
              id: 'chatgpt-plugin-share',
              method: 'tools/call',
              params: {
                name: 'share_template',
                arguments: {
                  project: baseResult.project,
                  mode: 'preview',
                  passcode: spec.passcode,
                  ttlDays: spec.ttlDays,
                },
              },
            }),
          });
          if (shareRes.ok) {
            const shareRpc = (await shareRes.json()) as {
              result?: { structuredContent?: Record<string, unknown> };
            };
            const s = shareRpc.result?.structuredContent;
            if (s) {
              baseResult.previewUrl = s.previewUrl as string | undefined;
              baseResult.password = s.password as string | undefined;
              baseResult.expiresAt = s.expiresAt as string | undefined;
              baseResult.remoteSynced = s.remoteSynced as boolean | undefined;
              baseResult.shareInstructions = s.shareInstructions as string | undefined;
            }
          }
        }
        return baseResult;
      }
    }
  } catch {
    /* Fall back to local standalone emitter + direct /api/share upload below */
  }

  const project = buildProjectAst(spec);
  const code = emitStandaloneFallbackCode(library, project);
  const meta = LIBRARY_META[library] || LIBRARY_META['react-pdf-renderer'];
  const isFallbackFontLib = [
    'pdf-lib',
    'xhtml2pdf',
    'pdfbox',
    'dompdf',
    'fpdf-php',
    'printpdf',
    'lopdf',
    'pdf-writer',
    'gofpdf',
  ].includes(library);
  const customFontSupport = isFallbackFontLib
    ? {
        autoEmbedded: false,
        level: 'manual-or-fallback' as const,
        badgeLabel: 'Standard 14 Fallback (Manual Custom TTF)',
        note: `Generated ${library} code defaults to PDF Standard 14 fonts (Helvetica/Times/Courier); wire local .ttf assets manually for custom typefaces.`,
      }
    : {
        autoEmbedded: true,
        level: 'auto-embedded' as const,
        badgeLabel: 'Auto Custom Fonts',
        note: 'Generated code automatically embeds or registers custom ProjectFont .ttf/URL entries.',
      };
  const cleanFont = spec.fontFamily?.trim();
  const isStandardFont =
    !cleanFont ||
    ['helvetica', 'times-roman', 'times', 'times new roman', 'courier', 'courier new', 'arial', 'sans-serif', 'serif', 'monospace'].includes(
      cleanFont.toLowerCase()
    );
  const fallbackWarnings =
    !isStandardFont && isFallbackFontLib
      ? [
          `[Custom Fonts] Special Font Falls Back to Standard PDF Font: Special font(s) (${cleanFont}) are not automatically embedded in generated ${library} code and will render using PDF Standard 14 fonts (Helvetica/Times/Courier). ${customFontSupport.note}`,
        ]
      : undefined;

  let previewUrl: string | undefined;
  let password: string | undefined;
  let expiresAt: string | undefined;
  let shareInstructions: string | undefined;
  let remoteSynced = false;

  if (spec.createPreview === true) {
    if (typeof spec.passcode === 'string' && spec.passcode.trim().length > 0) {
      const trimmed = spec.passcode.trim();
      if (trimmed.length < MIN_PASSCODE_LEN) {
        throw new Error(`Passcode must be at least ${MIN_PASSCODE_LEN} characters.`);
      }
      password = trimmed;
    } else {
      password = generateSecurePasscode();
    }
    const record = await createEncryptedSharePayload(project, password, spec.ttlDays ?? 7);
    const shareHeaders: Record<string, string> = { 'Content-Type': 'application/json' };
    if (shareApiKey) shareHeaders.Authorization = `Bearer ${shareApiKey}`;
    const upload = await uploadShareRecord(fetchImpl, normalizedBase, record, shareHeaders);
    remoteSynced = upload.remoteSynced;
    previewUrl = `${normalizedBase}/share/${upload.id}`;
    expiresAt = upload.expiresAt;
    shareInstructions = `Open ${previewUrl} and share/enter the password separately to unlock (the password is not included in the URL).`;
  }

  return {
    projectName: String(project.projectName),
    library,
    language: meta.language,
    extension: meta.extension,
    installCommand: meta.installCommand,
    docsUrl: meta.docsUrl,
    customFontSupport,
    ...(fallbackWarnings ? { warnings: fallbackWarnings } : {}),
    code,
    previewUrl,
    password,
    expiresAt,
    ...(shareInstructions ? { shareInstructions } : {}),
    remoteSynced,
    project,
    promptUser: {
      previewQuestion: 'Do you want to see the live PDF preview on CodePDF?',
      shareQuestion: 'Would you like to share this template with others? (Send the link and password separately.)',
    },
  };
}
