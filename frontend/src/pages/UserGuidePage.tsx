import React, { useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  BookOpen,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronsDownUp,
  Copy,
  HelpCircle,
  Info,
  Layers,
  LifeBuoy,
  Lightbulb,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  ShieldCheck,
  Wrench,
  X,
} from 'lucide-react';
import {
  FAQ_ITEMS,
  GUIDE_CATEGORIES,
  GUIDE_SECTIONS,
  QUICK_START_STEPS,
  TROUBLESHOOTING_ITEMS,
  type CalloutTone,
  type GuideCodeBlock,
  type GuideSection,
} from '../data/userGuideData';

interface SearchResultEntry {
  kind: 'section' | 'troubleshooting' | 'faq';
  id: string;
  sectionId: string;
  title: string;
  category: string;
  snippet: string;
}

const CALLOUT_STYLES: Record<CalloutTone, { box: string; icon: React.ReactNode }> = {
  info: {
    box: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-100',
    icon: <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-300" aria-hidden="true" />,
  },
  warning: {
    box: 'border-amber-500/40 bg-amber-500/10 text-amber-100',
    icon: <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />,
  },
  tip: {
    box: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-100',
    icon: <Lightbulb className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" aria-hidden="true" />,
  },
};

export const UserGuidePage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const topRef = useRef<HTMLDivElement>(null);

  const requestedId = searchParams.get('section') || 'introduction';
  const activeSection: GuideSection =
    GUIDE_SECTIONS.find((s) => s.id === requestedId) || GUIDE_SECTIONS[0];

  const [searchQuery, setSearchQuery] = useState('');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [openFaqIds, setOpenFaqIds] = useState<Record<string, boolean>>({
    'faq-what-is': true,
    'faq-invalid-response': true,
  });
  const [openTroubleIds, setOpenTroubleIds] = useState<Record<string, boolean>>({
    'ts-dns-not-propagated': true,
    'ts-invalid-verification-response': true,
  });
  const [troubleFilter, setTroubleFilter] = useState('');

  const selectSection = (sectionId: string, anchorId?: string) => {
    setSearchParams({ section: sectionId });
    setMobileNavOpen(false);
    if (anchorId) {
      setTimeout(() => {
        const el = document.getElementById(anchorId);
        if (el) el.scrollIntoView?.({ behavior: 'smooth', block: 'start' });
      }, 60);
    } else {
      topRef.current?.scrollIntoView?.({ behavior: 'smooth', block: 'start' });
    }
  };

  const handleCopy = (id: string, value: string) => {
    navigator.clipboard?.writeText(value);
    setCopiedId(id);
    setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1600);
  };

  const toggleFaq = (id: string) => {
    setOpenFaqIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const setAllFaqs = (expanded: boolean) => {
    const next: Record<string, boolean> = {};
    for (const f of FAQ_ITEMS) next[f.id] = expanded;
    setOpenFaqIds(next);
  };

  const toggleTrouble = (id: string) => {
    setOpenTroubleIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const searchResults = useMemo<SearchResultEntry[]>(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return [];

    const results: SearchResultEntry[] = [];

    for (const sec of GUIDE_SECTIONS) {
      const hay = [
        sec.title,
        sec.summary,
        sec.category,
        ...sec.blocks.flatMap((b) => [
          b.heading,
          ...(b.paragraphs || []),
          ...(b.bullets || []),
          ...(b.steps || []).flatMap((st) => [st.title, st.detail]),
          b.callout?.title || '',
          b.callout?.body || '',
          ...(b.codeBlocks || []).flatMap((cb) => [cb.label, cb.code]),
        ]),
      ]
        .join(' ')
        .toLowerCase();

      if (hay.includes(q)) {
        results.push({
          kind: 'section',
          id: `sr-${sec.id}`,
          sectionId: sec.id,
          title: `${sec.number}. ${sec.title}`,
          category: sec.category,
          snippet: sec.summary,
        });
      }
    }

    for (const ts of TROUBLESHOOTING_ITEMS) {
      const hay = [
        ts.errorTitle,
        ts.badgeText,
        ts.description,
        ts.whyItHappens,
        ts.howToIdentify,
        ts.whenToRetry,
        ...ts.steps,
        ts.codeExample?.code || '',
      ]
        .join(' ')
        .toLowerCase();
      if (hay.includes(q)) {
        results.push({
          kind: 'troubleshooting',
          id: `sr-${ts.id}`,
          sectionId: 'troubleshooting',
          title: `Troubleshooting: ${ts.errorTitle}`,
          category: 'Troubleshooting',
          snippet: ts.description,
        });
      }
    }

    for (const faq of FAQ_ITEMS) {
      if (`${faq.question} ${faq.answer} ${faq.category}`.toLowerCase().includes(q)) {
        results.push({
          kind: 'faq',
          id: `sr-${faq.id}`,
          sectionId: 'faq',
          title: `FAQ: ${faq.question}`,
          category: faq.category,
          snippet: faq.answer,
        });
      }
    }

    return results;
  }, [searchQuery]);

  const filteredTroubleshooting = useMemo(() => {
    const q = troubleFilter.trim().toLowerCase();
    if (!q) return TROUBLESHOOTING_ITEMS;
    return TROUBLESHOOTING_ITEMS.filter((item) =>
      `${item.errorTitle} ${item.badgeText} ${item.description} ${item.whyItHappens}`
        .toLowerCase()
        .includes(q)
    );
  }, [troubleFilter]);

  const activeIndex = GUIDE_SECTIONS.findIndex((s) => s.id === activeSection.id);
  const prevSection = activeIndex > 0 ? GUIDE_SECTIONS[activeIndex - 1] : null;
  const nextSection =
    activeIndex >= 0 && activeIndex < GUIDE_SECTIONS.length - 1
      ? GUIDE_SECTIONS[activeIndex + 1]
      : null;

  const tocEntries = useMemo(() => {
    const items = activeSection.blocks.map((b) => ({ id: b.id, label: b.heading }));
    if (activeSection.id === 'troubleshooting') {
      for (const ts of filteredTroubleshooting) {
        items.push({ id: ts.id, label: ts.errorTitle });
      }
    }
    if (activeSection.id === 'faq') {
      items.push({ id: 'faq-list', label: 'Frequently Asked Questions' });
    }
    return items;
  }, [activeSection, filteredTroubleshooting]);

  const renderCodeBlock = (block: GuideCodeBlock, keyPrefix: string) => {
    const cId = `${keyPrefix}-${block.label}`;
    return (
      <div
        key={cId}
        className="overflow-hidden rounded-xl border border-slate-700/80 bg-[#070C18]"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-[#0B1326] px-3.5 py-2 text-xs">
          <span className="font-medium text-slate-300">{block.label}</span>
          <button
            type="button"
            onClick={() => handleCopy(cId, block.code)}
            aria-label={block.copyLabel || `Copy ${block.label}`}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-cyan-300 transition hover:border-cyan-500/50 hover:text-white"
          >
            {copiedId === cId ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                <span className="text-emerald-300">Copied</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{block.copyLabel || 'Copy'}</span>
              </>
            )}
          </button>
        </div>
        <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-emerald-300">
          <code>{block.code}</code>
        </pre>
      </div>
    );
  };

  const renderSidebarNav = () => (
    <nav aria-label="Documentation sections" className="space-y-1">
      {GUIDE_SECTIONS.map((sec) => {
        const isSelected = sec.id === activeSection.id;
        return (
          <button
            key={sec.id}
            type="button"
            onClick={() => selectSection(sec.id)}
            aria-current={isSelected ? 'page' : undefined}
            className={`flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-left text-xs font-medium transition ${
              sec.parentId ? 'pl-7 text-[11px]' : ''
            } ${
              isSelected
                ? 'bg-gradient-to-r from-cyan-500/20 to-purple-500/15 text-cyan-300 ring-1 ring-cyan-500/40'
                : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
            }`}
          >
            <span className="w-7 shrink-0 font-mono text-[10px] text-slate-500">{sec.number}</span>
            <span className="truncate">{sec.title}</span>
          </button>
        );
      })}
    </nav>
  );

  return (
    <div ref={topRef} className="space-y-6">
      {/* Documentation Landing Header */}
      <section className="cyber-card relative overflow-hidden p-6 sm:p-8">
        <div className="pointer-events-none absolute -right-16 -top-16 h-56 w-56 rounded-full bg-cyan-500/10 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-20 left-1/3 h-56 w-56 rounded-full bg-purple-600/10 blur-3xl" />

        <div className="relative space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="max-w-2xl space-y-2">
              <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-semibold text-cyan-300">
                <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Help Center & Documentation</span>
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">
                AppShield AI User Guide
              </h1>
              <p className="text-sm text-slate-300 sm:text-base">
                Everything you need to monitor, understand, and improve your website security.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setMobileNavOpen(true)}
                className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-[#080D1B] px-3.5 py-2 text-xs font-semibold text-slate-200 hover:border-cyan-500/40 lg:hidden"
              >
                <Menu className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                <span>Topics ({GUIDE_SECTIONS.length})</span>
              </button>
              <button
                type="button"
                onClick={() => selectSection('troubleshooting')}
                className="inline-flex items-center gap-1.5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-3.5 py-2 text-xs font-semibold text-amber-300 hover:bg-amber-500/20"
              >
                <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Troubleshooting Center</span>
              </button>
              <button
                type="button"
                onClick={() => selectSection('faq')}
                className="inline-flex items-center gap-1.5 rounded-xl border border-purple-500/40 bg-purple-500/15 px-3.5 py-2 text-xs font-semibold text-purple-200 hover:bg-purple-500/25"
              >
                <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />
                <span>FAQ ({FAQ_ITEMS.length})</span>
              </button>
            </div>
          </div>

          {/* Real Search Documentation Bar */}
          <div className="relative max-w-2xl">
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search documentation (e.g. .well-known, DNS TXT, Token Mismatch, security score, PDF)..."
              aria-label="Search documentation"
              className="w-full rounded-xl border border-slate-700 bg-[#080D1B] py-2.5 pl-10 pr-10 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery('')}
                aria-label="Clear documentation search"
                className="absolute right-3 top-1/2 -translate-y-1/2 rounded p-1 text-slate-400 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            )}
          </div>

          {/* Search Results Panel (Real Filtered Matches Only) */}
          {searchQuery.trim() && (
            <div
              role="region"
              aria-label="Documentation search results"
              className="rounded-xl border border-cyan-500/30 bg-[#080D1B]/95 p-4"
            >
              <div className="mb-3 flex items-center justify-between text-xs text-slate-400">
                <span>
                  Found <strong className="text-white">{searchResults.length}</strong> matching documentation{' '}
                  {searchResults.length === 1 ? 'result' : 'results'} for &ldquo;{searchQuery.trim()}&rdquo;
                </span>
              </div>
              {searchResults.length === 0 ? (
                <p className="text-sm text-slate-400">
                  No matching articles, troubleshooting guides, or FAQs were found. Try searching for{' '}
                  <code className="text-cyan-300">verification</code>, <code className="text-cyan-300">SSL</code>,{' '}
                  <code className="text-cyan-300">headers</code>, <code className="text-cyan-300">Demo</code>, or{' '}
                  <code className="text-cyan-300">report</code>.
                </p>
              ) : (
                <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                  {searchResults.slice(0, 8).map((res) => (
                    <button
                      key={res.id}
                      type="button"
                      onClick={() => {
                        if (res.kind === 'troubleshooting') {
                          const tsId = res.id.replace('sr-', '');
                          setOpenTroubleIds((prev) => ({ ...prev, [tsId]: true }));
                          selectSection('troubleshooting', tsId);
                        } else if (res.kind === 'faq') {
                          const faqId = res.id.replace('sr-', '');
                          setOpenFaqIds((prev) => ({ ...prev, [faqId]: true }));
                          selectSection('faq', faqId);
                        } else {
                          selectSection(res.sectionId);
                        }
                        setSearchQuery('');
                      }}
                      className="rounded-xl border border-slate-800 bg-[#0D152B] p-3 text-left transition hover:border-cyan-500/50"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-cyan-300">{res.title}</span>
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">
                          {res.category}
                        </span>
                      </div>
                      <p className="mt-1 line-clamp-2 text-xs text-slate-400">{res.snippet}</p>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Quick-Start 4-Step Strip */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {QUICK_START_STEPS.map((q) => (
              <button
                key={q.step}
                type="button"
                onClick={() => selectSection(q.sectionId)}
                className="group rounded-xl border border-slate-800/90 bg-[#080D1B]/80 p-3.5 text-left transition hover:border-cyan-500/40 hover:bg-[#0D152B]"
              >
                <div className="flex items-center justify-between">
                  <span className="inline-flex h-6 w-6 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-500 to-purple-600 text-xs font-bold text-white">
                    {q.step}
                  </span>
                  <ChevronRight className="h-4 w-4 text-slate-500 transition group-hover:translate-x-0.5 group-hover:text-cyan-300" />
                </div>
                <p className="mt-2.5 text-xs font-semibold text-white">{q.title}</p>
                <p className="mt-1 text-[11px] leading-relaxed text-slate-400">{q.detail}</p>
              </button>
            ))}
          </div>

          {/* Popular Topics & Documentation Categories */}
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <span className="text-xs font-semibold text-slate-400">Popular Topics:</span>
            {GUIDE_SECTIONS.filter((s) => s.isPopular).map((sec) => (
              <button
                key={sec.id}
                type="button"
                onClick={() => selectSection(sec.id)}
                className={`rounded-full border px-3 py-1 text-xs transition ${
                  activeSection.id === sec.id
                    ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-300'
                    : 'border-slate-700/80 bg-[#080D1B] text-slate-300 hover:border-cyan-500/40 hover:text-white'
                }`}
              >
                {sec.title}
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* Mobile Drawer for Documentation Sidebar */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden" role="dialog" aria-modal="true" aria-label="Documentation navigation drawer">
          <div className="fixed inset-0 bg-black/70" onClick={() => setMobileNavOpen(false)} aria-hidden="true" />
          <div className="relative z-10 flex h-full w-80 max-w-[85vw] flex-col border-r border-slate-800 bg-[#0A1124] p-4">
            <div className="mb-3 flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Layers className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                <span className="text-sm font-semibold text-white">Documentation Sections</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close documentation menu"
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto">{renderSidebarNav()}</div>
          </div>
        </div>
      )}

      {/* Main 3-Column Help Center Workspace */}
      <div className="flex flex-col gap-6 lg:flex-row lg:items-start">
        {/* Desktop Collapsible Documentation Sidebar */}
        <aside
          aria-label="Documentation Sidebar"
          className={`hidden shrink-0 lg:block ${sidebarCollapsed ? 'w-14' : 'w-72'}`}
        >
          <div className="cyber-card sticky top-20 p-3">
            <div className="mb-2 flex items-center justify-between px-1">
              {!sidebarCollapsed && (
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Guide Contents
                </span>
              )}
              <button
                type="button"
                onClick={() => setSidebarCollapsed((c) => !c)}
                aria-label={sidebarCollapsed ? 'Expand guide sidebar' : 'Collapse guide sidebar'}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                {sidebarCollapsed ? <PanelLeftOpen className="h-4 w-4" /> : <PanelLeftClose className="h-4 w-4" />}
              </button>
            </div>
            {!sidebarCollapsed && <div className="max-h-[72vh] overflow-y-auto pr-1">{renderSidebarNav()}</div>}
          </div>
        </aside>

        {/* Active Documentation Article */}
        <article className="min-w-0 flex-1 space-y-6">
          <div className="cyber-card p-6 sm:p-8">
            {/* Breadcrumb Navigation */}
            <nav aria-label="Breadcrumb" className="mb-4 flex flex-wrap items-center gap-1.5 text-xs text-slate-400">
              <button
                type="button"
                onClick={() => selectSection('introduction')}
                className="hover:text-cyan-300"
              >
                User Guide
              </button>
              <ChevronRight className="h-3.5 w-3.5 text-slate-600" aria-hidden="true" />
              <span>{activeSection.category}</span>
              <ChevronRight className="h-3.5 w-3.5 text-slate-600" aria-hidden="true" />
              <span className="font-semibold text-cyan-300">{activeSection.title}</span>
            </nav>

            <div className="border-b border-slate-800/80 pb-5">
              <span className="font-mono text-xs font-semibold text-cyan-400">
                SECTION {activeSection.number}
              </span>
              <h2 className="mt-1 text-2xl font-bold text-white">{activeSection.title}</h2>
              <p className="mt-2 text-sm text-slate-300">{activeSection.summary}</p>
            </div>

            {/* Article Blocks */}
            <div className="mt-6 space-y-8">
              {activeSection.blocks.map((block) => (
                <section key={block.id} id={block.id} className="scroll-mt-24 space-y-4">
                  <h3 className="text-lg font-semibold text-white">{block.heading}</h3>

                  {block.paragraphs?.map((p, idx) => (
                    <p key={idx} className="text-sm leading-relaxed text-slate-300">
                      {p}
                    </p>
                  ))}

                  {block.steps && (
                    <ol className="space-y-3">
                      {block.steps.map((st, idx) => (
                        <li
                          key={idx}
                          className="flex gap-3.5 rounded-xl border border-slate-800 bg-[#080D1B]/80 p-4"
                        >
                          <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-cyan-500/20 text-xs font-bold text-cyan-300 ring-1 ring-cyan-500/30">
                            {idx + 1}
                          </span>
                          <div>
                            <p className="text-sm font-semibold text-white">{st.title}</p>
                            <p className="mt-1 text-xs leading-relaxed text-slate-300">{st.detail}</p>
                          </div>
                        </li>
                      ))}
                    </ol>
                  )}

                  {block.bullets && (
                    <ul className="space-y-2 rounded-xl border border-slate-800 bg-[#080D1B]/60 p-4 text-sm text-slate-300">
                      {block.bullets.map((b, idx) => (
                        <li key={idx} className="flex items-start gap-2.5 text-xs leading-relaxed sm:text-sm">
                          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
                          <span>{b}</span>
                        </li>
                      ))}
                    </ul>
                  )}

                  {block.table && (
                    <div className="overflow-x-auto rounded-xl border border-slate-800">
                      <table className="w-full text-left text-xs sm:text-sm">
                        <thead className="border-b border-slate-800 bg-[#080D1B] text-[11px] uppercase text-slate-400">
                          <tr>
                            {block.table.headers.map((h) => (
                              <th key={h} scope="col" className="px-4 py-3 font-semibold">
                                {h}
                              </th>
                            ))}
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70 bg-[#0A1124]/60">
                          {block.table.rows.map((row, rIdx) => (
                            <tr key={rIdx}>
                              {row.map((cell, cIdx) => (
                                <td
                                  key={cIdx}
                                  className={`px-4 py-3 ${
                                    cIdx === 0 ? 'font-semibold text-white' : 'text-slate-300'
                                  }`}
                                >
                                  {cell}
                                </td>
                              ))}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {block.codeBlocks?.map((cb) => renderCodeBlock(cb, block.id))}

                  {block.callout && (
                    <div
                      className={`flex items-start gap-3 rounded-xl border p-4 text-xs leading-relaxed ${
                        CALLOUT_STYLES[block.callout.tone].box
                      }`}
                    >
                      {CALLOUT_STYLES[block.callout.tone].icon}
                      <div>
                        <p className="font-semibold">{block.callout.title}</p>
                        <p className="mt-1 opacity-90">{block.callout.body}</p>
                      </div>
                    </div>
                  )}

                  {block.actionLink && (
                    <div>
                      <Link
                        to={block.actionLink.to}
                        className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-purple-600 px-4 py-2 text-xs font-semibold text-white shadow-lg shadow-cyan-500/20 hover:brightness-110"
                      >
                        <span>{block.actionLink.label}</span>
                        <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </Link>
                    </div>
                  )}
                </section>
              ))}

              {/* Dedicated Troubleshooting Center */}
              {activeSection.id === 'troubleshooting' && (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="relative flex-1 min-w-[220px]">
                      <Search
                        className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
                        aria-hidden="true"
                      />
                      <input
                        type="search"
                        value={troubleFilter}
                        onChange={(e) => setTroubleFilter(e.target.value)}
                        placeholder="Filter troubleshooting errors (e.g. HTTP 404, Token Mismatch, HTML)..."
                        aria-label="Filter troubleshooting errors"
                        className="w-full rounded-xl border border-slate-700 bg-[#080D1B] py-2 pl-9 pr-3 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                      />
                    </div>
                  </div>

                  <div className="space-y-3">
                    {filteredTroubleshooting.map((item) => {
                      const isOpen = Boolean(openTroubleIds[item.id]);
                      return (
                        <div
                          key={item.id}
                          id={item.id}
                          className="scroll-mt-24 overflow-hidden rounded-xl border border-slate-800 bg-[#080D1B]/90"
                        >
                          <button
                            type="button"
                            onClick={() => toggleTrouble(item.id)}
                            aria-expanded={isOpen}
                            className="flex w-full items-center justify-between gap-3 p-4 text-left hover:bg-slate-800/30"
                          >
                            <div className="flex flex-wrap items-center gap-2.5">
                              <span className="text-sm font-semibold text-white">{item.errorTitle}</span>
                              <span className="rounded-md border border-red-500/30 bg-red-500/10 px-2 py-0.5 font-mono text-[10px] text-red-300">
                                {item.badgeText}
                              </span>
                            </div>
                            <ChevronDown
                              className={`h-4 w-4 shrink-0 text-slate-400 transition-transform ${
                                isOpen ? 'rotate-180 text-cyan-300' : ''
                              }`}
                            />
                          </button>

                          {isOpen && (
                            <div className="space-y-3 border-t border-slate-800/80 p-4 text-xs leading-relaxed text-slate-300">
                              <p>
                                <strong className="text-white">Description: </strong>
                                {item.description}
                              </p>
                              <p>
                                <strong className="text-white">Why it happens: </strong>
                                {item.whyItHappens}
                              </p>
                              <p>
                                <strong className="text-white">How to identify: </strong>
                                {item.howToIdentify}
                              </p>
                              <div>
                                <strong className="text-white">Step-by-step solution:</strong>
                                <ol className="mt-1.5 list-decimal space-y-1 pl-5 text-slate-300">
                                  {item.steps.map((s, idx) => (
                                    <li key={idx}>{s}</li>
                                  ))}
                                </ol>
                              </div>
                              {item.codeExample && renderCodeBlock(item.codeExample, item.id)}
                              <p className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-2.5 text-emerald-200">
                                <strong>When to retry: </strong>
                                {item.whenToRetry}
                              </p>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Dedicated Expandable FAQ Section */}
              {activeSection.id === 'faq' && (
                <div id="faq-list" className="scroll-mt-24 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs text-slate-400">
                      Showing {FAQ_ITEMS.length} documented questions & answers
                    </span>
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={() => setAllFaqs(true)}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#080D1B] px-3 py-1.5 text-xs text-slate-200 hover:border-cyan-500/40"
                      >
                        <ChevronsDownUp className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
                        <span>Expand All</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setAllFaqs(false)}
                        className="rounded-lg border border-slate-700 bg-[#080D1B] px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                      >
                        Collapse All
                      </button>
                    </div>
                  </div>

                  <div className="space-y-2.5">
                    {FAQ_ITEMS.map((faq) => {
                      const isOpen = Boolean(openFaqIds[faq.id]);
                      return (
                        <div
                          key={faq.id}
                          id={faq.id}
                          className="scroll-mt-24 overflow-hidden rounded-xl border border-slate-800 bg-[#080D1B]/90"
                        >
                          <button
                            type="button"
                            onClick={() => toggleFaq(faq.id)}
                            aria-expanded={isOpen}
                            className="flex w-full items-center justify-between gap-3 p-4 text-left hover:bg-slate-800/30"
                          >
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-sm font-semibold text-white">{faq.question}</span>
                              <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-cyan-300">
                                {faq.category}
                              </span>
                            </div>
                            <ChevronDown
                              className={`h-4 w-4 shrink-0 text-slate-400 transition-transform ${
                                isOpen ? 'rotate-180 text-cyan-300' : ''
                              }`}
                            />
                          </button>
                          {isOpen && (
                            <div className="border-t border-slate-800/80 px-4 py-3 text-xs leading-relaxed text-slate-300 sm:text-sm">
                              {faq.answer}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            {/* Previous / Next Article Navigation + Back to Top */}
            <div className="mt-8 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 pt-5">
              <div className="flex flex-wrap items-center gap-2">
                {prevSection ? (
                  <button
                    type="button"
                    onClick={() => selectSection(prevSection.id)}
                    className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-[#080D1B] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40"
                  >
                    <ArrowLeft className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
                    <span>Prev: {prevSection.title}</span>
                  </button>
                ) : (
                  <span />
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => topRef.current?.scrollIntoView?.({ behavior: 'smooth', block: 'start' })}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800"
                >
                  <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Back to Top</span>
                </button>
                {nextSection && (
                  <button
                    type="button"
                    onClick={() => selectSection(nextSection.id)}
                    className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-purple-600 px-3.5 py-2 text-xs font-semibold text-white hover:brightness-110"
                  >
                    <span>Next: {nextSection.title}</span>
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Documentation Categories & In-App Support Hub */}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div className="cyber-card p-5">
              <h3 className="text-sm font-semibold text-white">Documentation Categories</h3>
              <div className="mt-3 space-y-2">
                {GUIDE_CATEGORIES.map((cat) => (
                  <button
                    key={cat.name}
                    type="button"
                    onClick={() => selectSection(cat.targetSectionId)}
                    className="flex w-full items-start justify-between gap-2 rounded-xl border border-slate-800 bg-[#080D1B] p-3 text-left transition hover:border-cyan-500/40"
                  >
                    <div>
                      <p className="text-xs font-semibold text-cyan-300">{cat.name}</p>
                      <p className="mt-0.5 text-[11px] text-slate-400">{cat.description}</p>
                    </div>
                    <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />
                  </button>
                ))}
              </div>
            </div>

            <div className="cyber-card flex flex-col justify-between p-5">
              <div>
                <div className="flex items-center gap-2 text-white">
                  <LifeBuoy className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                  <h3 className="text-sm font-semibold">Need Guided Help?</h3>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-slate-400">
                  Use the in-app diagnostics and guidance tools directly tailored to your registered websites and completed scans:
                </p>
                <ul className="mt-3 space-y-1.5 text-xs text-slate-300">
                  <li>• Verify live DNS TXT or HTTP .well-known diagnostics on <strong className="text-white">My Websites</strong>.</li>
                  <li>• Ask questions about recorded findings in <strong className="text-white">AI Security Advisor</strong>.</li>
                  <li>• Check AI provider reachability and alert rules in <strong className="text-white">Settings</strong>.</li>
                </ul>
              </div>
              <div className="mt-4 flex flex-wrap gap-2">
                <Link
                  to="/websites"
                  className="rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20"
                >
                  Open My Websites
                </Link>
                <Link
                  to="/advisor"
                  className="rounded-xl border border-purple-500/40 bg-purple-500/15 px-3 py-1.5 text-xs font-semibold text-purple-200 hover:bg-purple-500/25"
                >
                  Open AI Advisor
                </Link>
              </div>
            </div>
          </div>
        </article>

        {/* On This Page / Table of Contents */}
        <aside aria-label="On this page" className="hidden w-56 shrink-0 xl:block">
          <div className="cyber-card sticky top-20 p-4">
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">On This Page</p>
            <ul className="mt-3 space-y-1.5 text-xs">
              {tocEntries.map((item) => (
                <li key={item.id}>
                  <a
                    href={`#${item.id}`}
                    onClick={(e) => {
                      e.preventDefault();
                      document.getElementById(item.id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                    }}
                    className="block truncate text-slate-400 transition hover:text-cyan-300"
                  >
                    {item.label}
                  </a>
                </li>
              ))}
            </ul>
          </div>
        </aside>
      </div>
    </div>
  );
};
