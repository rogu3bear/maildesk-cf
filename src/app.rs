use leptos::{ev::SubmitEvent, prelude::*};
use leptos_meta::{provide_meta_context, Meta, MetaTags, Title};
use leptos_router::{
    components::{Route, Router, Routes, A},
    hooks::use_params_map,
    ParamSegment, SsrMode, StaticSegment, WildcardSegment,
};

use crate::api::{
    load_desk_view, load_thread, DeskSnapshot, QueueReply, RouteHealthSummary, RouteRun,
    ThreadDetail,
};

#[allow(dead_code)]
pub fn shell(options: LeptosOptions) -> impl IntoView {
    #[cfg(feature = "ssr")]
    crate::install_render_content_security_policy();

    view! {
        <!DOCTYPE html>
        <html lang="en">
            <head>
                <meta charset="utf-8"/>
                <meta name="viewport" content="width=device-width, initial-scale=1"/>
                <link rel="icon" href="/favicon.svg" type="image/svg+xml"/>
                <link rel="manifest" href="/site.webmanifest"/>
                <meta name="theme-color" content="#171914"/>
                <AutoReload options=options.clone()/>
                <HashedStylesheet options=options.clone()/>
                <EdgeHydrationScripts options=options/>
                <MetaTags/>
            </head>
            <body>
                <App/>
            </body>
        </html>
    }
}

#[component]
pub fn App() -> impl IntoView {
    provide_meta_context();

    view! {
        <Title text="maildesk-cf — Routing health, proven"/>
        <Meta
            name="description"
            content="A Cloudflare-native routing control plane where Rust policy chooses each destination, Gmail replies preserve public identity, and the Cloudflare CLI verifies deployed resources."
        />

        <Router>
            <Routes fallback=|| view! { <NotFoundPage/> }.into_view()>
                <Route path=StaticSegment("") view=HomePage ssr=SsrMode::OutOfOrder/>
                <Route
                    path=StaticSegment("architecture")
                    view=ArchitecturePage
                    ssr=SsrMode::OutOfOrder
                />
                <Route path=StaticSegment("desk") view=DeskPage ssr=SsrMode::OutOfOrder/>
                <Route
                    path=(
                        StaticSegment("desk"),
                        StaticSegment("thread"),
                        ParamSegment("id"),
                    )
                    view=ThreadPage
                    ssr=SsrMode::OutOfOrder
                />
                <Route path=WildcardSegment("any") view=NotFoundPage ssr=SsrMode::OutOfOrder/>
            </Routes>
        </Router>
    }
}

#[component]
fn SiteHeader(active: &'static str) -> impl IntoView {
    view! {
        <header class="site-header">
            <A href="/" attr:class="brand" attr:aria-label="maildesk-cf home">
                <span class="brand-mark" aria-hidden="true">
                    <span></span>
                    <span></span>
                </span>
                <span>"maildesk"<i>"·cf"</i></span>
            </A>
            <nav class="site-nav" aria-label="Primary navigation">
                <A href="/architecture" attr:aria-current=move || (active == "architecture").then_some("page")>
                    "Architecture"
                </A>
                <A href="/desk" attr:class="nav-action" attr:aria-current=move || (active == "desk").then_some("page")>
                    "Routing health"
                    <span aria-hidden="true">"↗"</span>
                </A>
            </nav>
        </header>
    }
}

#[component]
fn HomePage() -> impl IntoView {
    view! {
        <div class="site-frame">
            <SiteHeader active="home"/>
            <main>
                <section class="hero-section" aria-labelledby="hero-title">
                    <div class="hero-copy">
                        <p class="eyebrow"><span></span>"Cloudflare-native mail routing"</p>
                        <h1 id="hero-title">
                            "Route at the edge."
                            <em>"Reply with the right identity."</em>
                            "Prove every step."
                        </h1>
                        <p class="hero-lede">
                            "maildesk-cf routes website mail into existing operator inboxes, relays ordinary Gmail replies from the right public identity, and keeps every readiness claim tied to evidence."
                        </p>
                        <div class="hero-actions">
                            <A href="/desk" attr:class="button button--primary">
                                "Open routing health" <span aria-hidden="true">"↗"</span>
                            </A>
                            <A href="/architecture" attr:class="text-link">
                                "Read the architecture" <span aria-hidden="true">"→"</span>
                            </A>
                        </div>
                    </div>

                    <RouteInstrument/>
                </section>

                <section class="statement-section" aria-labelledby="statement-title">
                    <p class="section-index">"01 / The difference"</p>
                    <div>
                        <h2 id="statement-title">"A routing control plane, not another inbox."</h2>
                        <p>
                            "The router decides where mail belongs. Existing Gmail inboxes remain the reading and reply surface. Routing health makes configuration, failures, and proof state legible without retaining a second mailbox."
                        </p>
                    </div>
                </section>

                <EvidencePlanes/>

                <section class="principles-section" aria-labelledby="principles-title">
                    <div class="section-heading">
                        <p class="section-index">"03 / Product rules"</p>
                        <h2 id="principles-title">"Boring where trust is expensive."</h2>
                    </div>
                    <div class="principle-grid">
                        <article>
                            <span>"A"</span>
                            <h3>"Policy before provider glue"</h3>
                            <p>"Rust owns alias matching, operator selection, and reply authorization. Workers adapt; they do not invent policy."</p>
                        </article>
                        <article>
                            <span>"B"</span>
                            <h3>"Identity before send"</h3>
                            <p>"The selected From identity stays visible at the protected action—not buried in settings or inferred after delivery."</p>
                        </article>
                        <article>
                            <span>"C"</span>
                            <h3>"Evidence before reassurance"</h3>
                            <p>"Source intent, local proof, deployment, and live readback remain separate so a green build never masquerades as mail readiness."</p>
                        </article>
                    </div>
                </section>

                <section class="closing-section">
                    <div>
                        <p class="eyebrow"><span></span>"Operator experience"</p>
                        <h2>"See what is routed, what is proven, and what needs correction."</h2>
                    </div>
                    <A href="/desk" attr:class="button button--light">
                        "Open routing health" <span aria-hidden="true">"↗"</span>
                    </A>
                </section>
            </main>
            <SiteFooter/>
        </div>
    }
}

#[component]
fn RouteInstrument() -> impl IntoView {
    let stages = [
        ("01", "Edge", "Envelope accepted"),
        ("02", "Policy", "Role alias matched"),
        ("03", "Spool", "Temporary MIME only"),
        ("04", "Inbox", "Operator authenticated"),
        ("05", "Relay", "Public identity verified"),
    ];

    view! {
        <aside class="route-instrument" aria-label="Illustrative mail chain of custody">
            <div class="instrument-head">
                <div>
                    <span class="live-dot"></span>
                    <span>"Chain of custody"</span>
                </div>
                <code>"example.com"</code>
            </div>
            <div class="route-line" aria-hidden="true"><span></span></div>
            <ol>
                {stages.into_iter().map(|(index, title, detail)| view! {
                    <li>
                        <span class="stage-index">{index}</span>
                        <div>
                            <strong>{title}</strong>
                            <small>{detail}</small>
                        </div>
                        <i aria-hidden="true"></i>
                    </li>
                }).collect_view()}
            </ol>
            <div class="instrument-foot">
                <span>"Illustrative template flow"</span>
                <span>"No live mail shown"</span>
            </div>
        </aside>
    }
}

#[component]
fn EvidencePlanes() -> impl IntoView {
    let planes = [
        ("Template", "Source + local proof", "Buildable and scrubbed"),
        (
            "Instance",
            "Private configuration",
            "Policy and bindings validate",
        ),
        (
            "Edge",
            "Deployment + readback",
            "Workers and resources match",
        ),
        (
            "Mail",
            "Targeted end-to-end proof",
            "Route through audited reply",
        ),
    ];

    view! {
        <section class="evidence-section" aria-labelledby="evidence-title">
            <div class="section-heading">
                <p class="section-index">"02 / Proof planes"</p>
                <h2 id="evidence-title">"Ready is not one thing."</h2>
                <p>"Each plane answers a different operational question. None inherits proof from the one before it."</p>
            </div>
            <ol class="evidence-grid">
                {planes.into_iter().enumerate().map(|(position, (title, source, detail))| view! {
                    <li>
                        <span class="plane-number">{format!("0{}", position + 1)}</span>
                        <h3>{title}</h3>
                        <p>{source}</p>
                        <small>{detail}</small>
                    </li>
                }).collect_view()}
            </ol>
        </section>
    }
}

#[component]
fn ArchitecturePage() -> impl IntoView {
    view! {
        <div class="site-frame">
            <SiteHeader active="architecture"/>
            <main class="document-page">
                <header class="document-hero">
                    <p class="eyebrow"><span></span>"Architecture"</p>
                    <h1>"One message. Six explicit boundaries."</h1>
                    <p>"maildesk-cf keeps policy, provider events, queryable state, opaque artifacts, asynchronous work, and account authority separate enough to test and prove."</p>
                </header>

                <section class="architecture-map" aria-label="Maildesk system map">
                    <div class="map-spine" aria-hidden="true"></div>
                    <article><span>"01"</span><h2>"Email Routing"</h2><p>"Cloudflare receives the envelope and invokes a bounded Email Worker adapter."</p><code>"attacker-controlled envelope + MIME"</code></article>
                    <article><span>"02"</span><h2>"Rust router"</h2><p>"Typed policy resolves domain, alias, operators, and the default reply identity."</p><code>"fail closed on unknown or unauthorized"</code></article>
                    <article><span>"03"</span><h2>"D1 + R2"</h2><p>"D1 stores body-free policy, relay, proof, and audit metadata. R2 holds immutable policy revisions and bounded temporary MIME spools."</p><code>"routing state ≠ mailbox archive"</code></article>
                    <article><span>"04"</span><h2>"Queues"</h2><p>"Parsing, notification, indexing, and outbound attempts move asynchronously with audit evidence."</p><code>"queued ≠ delivered"</code></article>
                    <article><span>"05"</span><h2>"Routing health"</h2><p>"An authenticated operator sees declared routes, provider observations, proof state, and bounded failures without message content."</p><code>"evidence before readiness"</code></article>
                    <article><span>"06"</span><h2>"Cloudflare CLI"</h2><p>"Operators preview changes and verify deployed resources outside the mail runtime."</p><code>"source ≠ live Cloudflare state"</code></article>
                </section>

                <section class="architecture-cta">
                    <p>"The UI can change. The router and evidence boundaries are the product spine."</p>
                    <A href="/desk" attr:class="button button--primary">"Open routing health" <span aria-hidden="true">"↗"</span></A>
                </section>
            </main>
            <SiteFooter/>
        </div>
    }
}

#[component]
fn DeskPage() -> impl IntoView {
    // Keep the selection outside the snapshot so a failed refresh and retry preserve it.
    let route_page = RwSignal::new(1_usize);
    let refresh = RwSignal::new(0_usize);
    let snapshot = Resource::new(
        move || refresh.get(),
        |_| async move { load_desk_view().await },
    );

    view! {
        <Suspense fallback=move || view! { <DeskLoading/> }>
            {move || match snapshot.get() {
                None => view! { <DeskLoading/> }.into_any(),
                Some(Err(error)) => view! {
                    <DeskFailure message=user_facing_server_error(error.to_string()) refresh=refresh/>
                }.into_any(),
                Some(Ok(data)) => {
                    // Track here, before the untracked components, so page changes and
                    // refreshed snapshots both rebuild the same positional row list.
                    route_page.track();
                    view! {
                        <DeskLoaded data=data refresh=refresh route_page=route_page/>
                    }.into_any()
                }
            }}
        </Suspense>
    }
}

#[component]
fn DeskLoading() -> impl IntoView {
    view! {
        <div class="desk-page desk-state-shell">
            <div class="loading-route" aria-live="polite">
                <span class="live-dot"></span>
                <p>"Loading the mail assigned to you…"</p>
            </div>
        </div>
    }
}

#[component]
fn DeskFailure(message: String, refresh: RwSignal<usize>) -> impl IntoView {
    view! {
        <div class="desk-page desk-state-shell">
            <section class="state-card" role="alert">
                <p class="eyebrow"><span></span>"Desk unavailable"</p>
                <h1>"Your desk could not be loaded."</h1>
                <p>{message}</p>
                <button class="button button--primary" type="button" on:click=move |_| refresh.update(|value| *value += 1)>
                    "Try again"
                </button>
            </section>
        </div>
    }
}

#[component]
fn DeskLoaded(
    data: DeskSnapshot<RouteRun>,
    refresh: RwSignal<usize>,
    route_page: RwSignal<usize>,
) -> impl IntoView {
    let DeskSnapshot {
        operator,
        preview,
        threads,
        open_count,
        outbound_mode,
        operator_delivery_mode,
        routes,
    } = data;
    if operator_delivery_mode == "inbox_relay" {
        return view! {
            <RoutingHealthDashboard operator=operator preview=preview routes=routes refresh=refresh route_page=route_page/>
        }
        .into_any();
    }
    let thread_count = threads.len();
    let has_threads = !threads.is_empty();
    let initials = operator
        .split(['@', '.', '-', '_'])
        .filter_map(|part| part.chars().next())
        .take(2)
        .collect::<String>()
        .to_uppercase();
    let mode_label = if outbound_mode == "disabled" {
        "Receive-only"
    } else {
        "Policy-gated send"
    };

    view! {
        <div class="desk-page">
            <header class="desk-topbar">
                <A href="/" attr:class="brand brand--desk" attr:aria-label="maildesk-cf home">
                    <span class="brand-mark" aria-hidden="true"><span></span><span></span></span>
                    <span>"maildesk"<i>"·cf"</i></span>
                </A>
                <div class="desk-environment">
                    <span class:preview-badge=preview class:live-badge=move || !preview>
                        {if preview { "Template preview" } else { "Access protected" }}
                    </span>
                    <span>{mode_label}</span>
                </div>
                <div class="operator-pill">
                    <span>{initials}</span>
                    <div><strong>"Operator"</strong><small>{operator}</small></div>
                </div>
            </header>

            <main class="desk-shell">
                <aside class="desk-sidebar">
                    <nav aria-label="Desk navigation">
                        <a class="desk-nav-item desk-nav-item--active" href="#attention"><span>"Attention"</span><b>{open_count}</b></a>
                        <a class="desk-nav-item" href="#readiness"><span>"Readiness"</span><b>"4"</b></a>
                        <a class="desk-nav-item" href="#activity"><span>"Audit activity"</span><b>"→"</b></a>
                    </nav>
                    <div class="sidebar-note">
                        <span>"Outbound"</span>
                        <strong>{mode_label}</strong>
                        <p>{if outbound_mode == "disabled" { "Receive-only is a valid posture—not an error." } else { "Every reply still passes identity authorization before Queue submission." }}</p>
                    </div>
                </aside>

                <section class="desk-workspace" id="attention">
                    <header class="workspace-head">
                        <div>
                            <p class="eyebrow"><span></span>"Operator desk"</p>
                            <h1>{if open_count == 0 { "Nothing needs attention." } else { "Mail needs your judgment." }}</h1>
                            <p>{if preview { "This state is intentionally empty: the public template never presents invented messages as production data." } else { "Only threads assigned to the authenticated Access identity appear here." }}</p>
                        </div>
                        <button class="button button--quiet" type="button" on:click=move |_| refresh.update(|value| *value += 1)>
                            "Refresh desk"
                        </button>
                    </header>

                    <div class="desk-grid">
                        <section class="thread-panel" aria-labelledby="thread-list-title">
                            <div class="panel-title">
                                <div><span>{format!("{thread_count:02}")}</span><h2 id="thread-list-title">"Attention queue"</h2></div>
                                <small>{if preview { "No authenticated projection" } else { "Operator scoped" }}</small>
                            </div>
                            {if has_threads {
                                view! {
                                    <ol class="thread-list">
                                        {threads.into_iter().map(|thread| {
                                            let href = format!("/desk/thread/{}", thread.id);
                                            view! {
                                                <li>
                                                    <A href=href attr:class="thread-row">
                                                        <div class="thread-status" data-status=thread.status.clone()></div>
                                                        <div class="thread-copy">
                                                            <span>{thread.external_sender}</span>
                                                            <strong>{thread.subject}</strong>
                                                            <small>{thread.route_address}" · "{thread.message_count}" messages"</small>
                                                        </div>
                                                        <time>{thread.updated_at}</time>
                                                        <span aria-hidden="true">"→"</span>
                                                    </A>
                                                </li>
                                            }
                                        }).collect_view()}
                                    </ol>
                                }.into_any()
                            } else {
                                view! {
                                    <div class="desk-empty">
                                        <div class="empty-glyph" aria-hidden="true"><span></span><span></span><span></span></div>
                                        <h3>"The queue is quiet."</h3>
                                        <p>{if preview { "Connect a private instance to replace this state with real operator-scoped mail." } else { "No open or closed threads are assigned to this operator." }}</p>
                                        <A href="/architecture" attr:class="text-link">"Review the data boundary" <span aria-hidden="true">"→"</span></A>
                                    </div>
                                }.into_any()
                            }}
                        </section>

                        <aside class="evidence-panel" id="readiness" aria-labelledby="readiness-title">
                            <div class="panel-title">
                                <div><span>"04"</span><h2 id="readiness-title">"Readiness planes"</h2></div>
                                <small>{if preview { "Source view" } else { "Runtime view" }}</small>
                            </div>
                            <EvidenceRow name="Template" state="Local proof is independent" tone="neutral"/>
                            <EvidenceRow name="Instance" state=if preview { "Private configuration required" } else { "Desk database resolved" } tone="neutral"/>
                            <EvidenceRow name="Edge" state="Live readback required" tone="attention"/>
                            <EvidenceRow name="Mail" state="Targeted proof required" tone="attention"/>
                            <div class="evidence-note">
                                <strong>"Why the labels matter"</strong>
                                <p>"A build can pass while the account is unconfigured. A Worker can deploy while mail delivery remains unproven."</p>
                            </div>
                        </aside>
                    </div>

                    <section class="audit-strip" id="activity">
                        <div><span class="audit-icon">"↳"</span><p><strong>"Audit follows the thread."</strong> "Authorization, queue attempt, provider result, and delivery remain distinct events."</p></div>
                        <time>{if preview { "No live evidence" } else { "Open a thread" }}</time>
                    </section>
                </section>
            </main>
        </div>
    }.into_any()
}

const ROUTES_PER_PAGE: usize = 50;
// Numbered pages start at one. Operators can opt into the full list for browser Find.
const ALL_ROUTES: usize = 0;

fn route_range(page: usize, count: usize) -> std::ops::Range<usize> {
    if page == ALL_ROUTES || count == 0 {
        return 0..count;
    }
    let start = (page.min(count.div_ceil(ROUTES_PER_PAGE)) - 1) * ROUTES_PER_PAGE;
    start..start.saturating_add(ROUTES_PER_PAGE).min(count)
}

fn route_rows(
    runs: &[RouteRun],
    range: std::ops::Range<usize>,
) -> impl Iterator<Item = (&String, &RouteHealthSummary)> {
    runs.iter()
        .flat_map(|run| {
            run.addresses
                .iter()
                .map(move |address| (address, &run.detail))
        })
        .skip(range.start)
        .take(range.len())
}

#[component]
fn RoutingHealthDashboard(
    operator: String,
    preview: bool,
    routes: Vec<RouteRun>,
    route_page: RwSignal<usize>,
    refresh: RwSignal<usize>,
) -> impl IntoView {
    let exception_count: usize = routes
        .iter()
        .filter(|run| route_needs_attention(&run.detail))
        .map(|run| run.addresses.len())
        .sum();
    let ready_count: usize = routes
        .iter()
        .filter(|run| projected_route_class(&run.detail) == "current")
        .map(|run| run.addresses.len())
        .sum();
    let route_count: usize = routes.iter().map(|run| run.addresses.len()).sum();
    let pages = route_count.div_ceil(ROUTES_PER_PAGE);
    // Only a successful snapshot can clamp the selection.
    let selected = route_page.get_untracked();
    let page = if pages <= 1 { 1 } else { selected.min(pages) };
    if page != selected {
        route_page.set(page);
    }
    let visible = route_range(page, route_count);
    let first = visible.start + 1;

    view! {
        <div class="desk-page">
            <header class="desk-topbar">
                <A href="/" attr:class="brand brand--desk" attr:aria-label="maildesk-cf home">
                    <span class="brand-mark" aria-hidden="true"><span></span><span></span></span>
                    <span>"maildesk"<i>"·cf"</i></span>
                </A>
                <div class="desk-environment">
                    <span class:preview-badge=preview class:live-badge=move || !preview>
                        {if preview { "Template preview" } else { "Access protected" }}
                    </span>
                    <span>"Inbox relay · routing only"</span>
                </div>
                <div class="operator-pill"><div><strong>"Operator"</strong><small>{operator}</small></div></div>
            </header>
            <main class="desk-shell">
                <aside class="desk-sidebar">
                    <nav aria-label="Routing navigation">
                        <a class="desk-nav-item desk-nav-item--active" href="#routes"><span>"Declared routes"</span><b>{route_count}</b></a>
                        <a class="desk-nav-item" href="#exceptions"><span>"Exceptions"</span><b>{exception_count}</b></a>
                        <a class="desk-nav-item" href="#proof"><span>"Current observations"</span><b>{ready_count}</b></a>
                    </nav>
                    <div class="sidebar-note">
                        <span>"Product boundary"</span>
                        <strong>"No message content"</strong>
                        <p>"This surface shows declared configuration and evidence state. Read and reply to routed mail in the existing operator inbox."</p>
                    </div>
                </aside>
                <section class="desk-workspace" id="routes">
                    <header class="workspace-head">
                        <div>
                            <p class="eyebrow"><span></span>"Routing health"</p>
                            <h1>{if exception_count == 0 { "Routes are declared. Proof remains explicit." } else { "Mail routes need attention." }}</h1>
                            <p>"Provider acceptance, inbox receipt, and external reply receipt are independent states. Nothing becomes mail-ready from deployment alone."</p>
                        </div>
                        <button class="button button--quiet" type="button" on:click=move |_| refresh.update(|value| *value += 1)>"Refresh routes"</button>
                    </header>
                    <section class="thread-panel" id="exceptions" aria-labelledby="route-health-title">
                        <div class="panel-title"><div><span>{format!("{route_count:02}")}</span><h2 id="route-health-title">"Domain and alias health"</h2></div><small>"Body-free metadata"</small></div>
                        {if routes.is_empty() {
                            view! { <div class="desk-empty"><h3>"No routes have been projected."</h3><p>"Run the policy-sync command against a migrated local D1 database before deployment planning."</p></div> }.into_any()
                        } else {
                            view! {
                                {(pages > 1).then(|| view! {
                                    <nav class="route-pages" aria-label="Route pages">
                                        <button class="button button--quiet" type="button" aria-controls="proof"
                                            disabled=move || { route_page.get() <= 1 }
                                            on:click=move |_| route_page.update(|page| { if *page > 1 { *page -= 1; } })>"Previous"</button>
                                        <label>"Page "
                                            <select aria-controls="proof" prop:value=move || route_page.get().to_string()
                                                on:change=move |event| {
                                                    if let Ok(page) = event_target_value(&event).parse::<usize>() {
                                                        if page <= pages && page != route_page.get_untracked() {
                                                            route_page.set(page);
                                                        }
                                                    }
                                                }>
                                                {(1..=pages).map(|page| view! {
                                                    <option value=page.to_string() selected={page == route_page.get_untracked()}>{page}</option>
                                                }).collect_view()}
                                                <option value="0" selected={route_page.get_untracked() == ALL_ROUTES}>"All routes"</option>
                                            </select>
                                        </label>
                                        <button class="button button--quiet" type="button" aria-controls="proof"
                                            disabled=move || { route_page.get() == ALL_ROUTES || route_page.get() >= pages }
                                            on:click=move |_| route_page.update(|page| { if (1..pages).contains(page) { *page += 1; } })>"Next"</button>
                                        <span role="status">{format!("Routes {first}–{} of {route_count}", visible.end)}</span>
                                    </nav>
                                })}
                                <ol class="thread-list" id="proof" start=first>
                                    {route_rows(&routes, visible).map(|(address, route)| {
                                        let needs_attention = route_needs_attention(route);
                                        let observed = route.observed_provider.clone().unwrap_or_else(|| "unobserved".to_string());
                                        let inbound_provider = proof_timestamp(route.last_inbound_provider_accepted_at.as_deref());
                                        let inbound_provider_ids = if route.last_inbound_provider_message_ids.is_empty() { "Not recorded".to_string() } else { route.last_inbound_provider_message_ids.join(", ") };
                                        let inbox_verified = proof_timestamp(route.last_inbox_verified_at.as_deref());
                                        let reply_provider = proof_timestamp(route.last_reply_provider_accepted_at.as_deref());
                                        let reply_provider_id = route.last_reply_provider_message_id.clone().unwrap_or_else(|| "Not recorded".to_string());
                                        let reply_verified = proof_timestamp(route.last_reply_verified_at.as_deref());
                                        let next = next_route_action(route);
                                        let revision = route.policy_sha256.clone().unwrap_or_else(|| "unbound".to_string());
                                        let route_state = projected_route_class(route).to_string();
                                        let projection = route.operational_status.as_ref().filter(|_| route.projection_state == "current");
                                        let observed_at = projection.map(|status| status.observed_at.clone()).unwrap_or_else(|| "Not observed".to_string());
                                        let processing = projection.map(|status| status.inbound_processing.clone()).unwrap_or_else(|| "unknown".to_string());
                                        let activation = projection.map(|status| if status.ordinary_authority_active { "Authorized" } else { "Inactive" }).unwrap_or("Unknown");
                                        let reply_processing = projection.map(|status| if status.ordinary_reply_enabled { "Enabled" } else { "Disabled" }).unwrap_or("Unknown");
                                        let dispatch = projection.map(|status| status.pending_dispatch.to_string()).unwrap_or_else(|| "Unknown".to_string());
                                        let proof_freshness = projection.map(|status| format!("Inbox {} · reply {}", status.inbox_proof, status.reply_proof)).unwrap_or_else(|| "Unknown".to_string());
                                        let reasons = projection.map(|status| status.reason_codes.join(", ")).unwrap_or_else(|| "projection_unavailable".to_string());
                                        let projection_revision = projection.map(|status| status.projection_revision.clone()).unwrap_or_else(|| "unavailable".to_string());
                                        let outcomes = projection.map(|status| format!("Inbound {} · reply {}", status.inbound_outcome, status.reply_outcome)).unwrap_or_else(|| "Unknown".to_string());
                                        let queue_state = projection.map(|status| format!("Queue pending {} · unresolved provider outcomes {}", status.pending_queue, status.unknown_provider_attempts)).unwrap_or_else(|| "Queue and provider state unknown".to_string());
                                        view! {
                                            <li>
                                                <article class="thread-row">
                                                    <div class="thread-status" data-status=if needs_attention { "open" } else { "closed" }></div>
                                                    <div class="thread-copy route-health-copy">
                                                        <span>{route.decision_kind.clone()}" · "{route_state}" · "{route.operator_count}" destinations"</span>
                                                        <strong>{address.clone()}</strong>
                                                        <small>"Reply as "{route.reply_identity.clone()}</small>
                                                        <small>"Desired "{route.desired_provider.clone()}" · observed "{observed}</small>
                                                        <small>"Inbound processing: "{processing}" · ordinary authority: "{activation}</small>
                                                        <small>"Ordinary reply processing: "{reply_processing}" · pending dispatch: "{dispatch}</small>
                                                        <small>"Known provider outcomes: "{outcomes}</small>
                                                        <small>{queue_state}</small>
                                                        <small>{proof_freshness}</small>
                                                        <small>"Status observed: "{observed_at}</small>
                                                        <small>"Status revision: "{projection_revision}" · reasons: "{reasons}</small>
                                                        <small>"Policy revision "{revision}</small>
                                                        <small>"Inbound provider accepted: "{inbound_provider}</small>
                                                        <small>"Inbound provider IDs: "{inbound_provider_ids}</small>
                                                        <small>"Inbox verified: "{inbox_verified}</small>
                                                        <small>"Reply provider accepted: "{reply_provider}</small>
                                                        <small>"Reply provider ID: "{reply_provider_id}</small>
                                                        <small>"External reply verified: "{reply_verified}</small>
                                                        <small>"Next: "{next}</small>
                                                    </div>
                                                    <time>{route.last_error_code.clone().unwrap_or_else(|| "No error recorded".to_string())}</time>
                                                </article>
                                            </li>
                                        }
                                    }).collect_view()}
                                </ol>
                            }.into_any()
                        }}
                    </section>
                </section>
            </main>
        </div>
    }
}

fn proof_timestamp(value: Option<&str>) -> String {
    value.unwrap_or("Not recorded").to_string()
}

fn projected_route_class(route: &RouteHealthSummary) -> &str {
    if route.projection_state != "current" {
        return if route.projection_state == "stale" {
            "stale"
        } else {
            "unknown"
        };
    }
    route
        .operational_status
        .as_ref()
        .map(|status| status.classification.as_str())
        .unwrap_or("unknown")
}

fn route_needs_attention(route: &RouteHealthSummary) -> bool {
    matches!(
        projected_route_class(route),
        "needs_attention" | "unverified" | "unknown" | "stale"
    )
}

fn next_route_action(route: &RouteHealthSummary) -> &'static str {
    if route.projection_state != "current" {
        return "Refresh the body-free status projection";
    }
    let action = route
        .operational_status
        .as_ref()
        .map(|status| status.next_action.as_str())
        .unwrap_or("refresh_projection");
    match action {
        "none" => "No action required by this observation",
        "review_enrollment" => "Review the recorded enrollment decision",
        "review_processing_modes" => "Review the governed processing switches",
        "reconcile_provider_outcome" => "Reconcile the existing provider attempt; do not resend",
        "inspect_delivery_recovery"
            if route.operational_status.as_ref().is_some_and(|status| {
                status
                    .reason_codes
                    .iter()
                    .any(|reason| reason == "delivery_payload_missing_observed")
            }) =>
        {
            "The recovery payload was last observed missing; inspect the held delivery"
        }
        "inspect_delivery_recovery" => "Inspect the held delivery and its recovery payload",
        "recover_dispatch_by_claim_id" => {
            "Recover the known-unsent dispatch by its durable claim ID"
        }
        "observe_queue" => "Inspect the existing Queue delivery",
        "review_quarantine" => "Review the route quarantine and its exact release lineage",
        "review_route_activation" => "Review explicit ordinary route activation",
        "record_inbox_receipt" => "Record a bounded independent inbox receipt",
        "record_reply_receipt" => "Record a bounded independent external reply receipt",
        _ => "Refresh the body-free status projection",
    }
}

#[component]
fn EvidenceRow(name: &'static str, state: &'static str, tone: &'static str) -> impl IntoView {
    view! {
        <div class=format!("evidence-row evidence-row--{tone}")>
            <span class="evidence-state" aria-hidden="true"></span>
            <div><strong>{name}</strong><small>{state}</small></div>
            <span aria-hidden="true">"→"</span>
        </div>
    }
}

#[component]
fn ThreadPage() -> impl IntoView {
    let params = use_params_map();
    let id = move || {
        params
            .read()
            .get("id")
            .unwrap_or_else(|| "unknown".to_string())
    };
    let refresh = RwSignal::new(0_usize);
    let thread = Resource::new(
        move || (id(), refresh.get()),
        |(thread_id, _)| async move { load_thread(thread_id).await },
    );

    view! {
        <Suspense fallback=move || view! { <DeskLoading/> }>
            {move || match thread.get() {
                None => view! { <DeskLoading/> }.into_any(),
                Some(Err(error)) => view! {
                    <div class="site-frame">
                        <SiteHeader active="desk"/>
                        <main class="state-page">
                            <p class="eyebrow"><span></span>"Protected thread route"</p>
                            <h1>"This thread is unavailable."</h1>
                            <p>{user_facing_server_error(error.to_string())}</p>
                            <A href="/desk" attr:class="button button--primary">"Return to the desk"</A>
                        </main>
                        <SiteFooter/>
                    </div>
                }.into_any(),
                Some(Ok(data)) => view! { <ThreadLoaded data=data refresh=refresh/> }.into_any(),
            }}
        </Suspense>
    }
}

#[component]
fn ThreadLoaded(data: ThreadDetail, refresh: RwSignal<usize>) -> impl IntoView {
    let thread_id = data.thread.id.clone();
    let can_reply = data.outbound_mode != "disabled";
    let from_identity = RwSignal::new(
        data.allowed_reply_identities
            .first()
            .cloned()
            .unwrap_or_default(),
    );
    let subject = RwSignal::new(format!("Re: {}", data.thread.subject));
    let body = RwSignal::new(String::new());
    let local_error = RwSignal::new(None::<String>);
    let reply_action = ServerAction::<QueueReply>::new();

    let on_submit = move |event: SubmitEvent| {
        event.prevent_default();
        let subject_value = subject.get_untracked();
        let body_value = body.get_untracked();
        if let Some(message) = reply_form_error(&subject_value, &body_value) {
            local_error.set(Some(message.to_string()));
            return;
        }
        local_error.set(None);
        reply_action.dispatch(QueueReply {
            thread_id: thread_id.clone(),
            from_identity: from_identity.get_untracked(),
            subject: subject_value,
            body: body_value,
        });
    };
    let action_error = move || {
        reply_action
            .value()
            .get()
            .and_then(|result| result.err().map(|error| error.to_string()))
    };

    view! {
        <div class="thread-page">
            <header class="desk-topbar">
                <A href="/desk" attr:class="brand brand--desk" attr:aria-label="Return to maildesk">
                    <span class="brand-mark" aria-hidden="true"><span></span><span></span></span>
                    <span>"maildesk"<i>"·cf"</i></span>
                </A>
                <div class="desk-environment"><span class="live-badge">"Protected thread"</span><span>{data.thread.route_address.clone()}</span></div>
                <button class="button button--quiet" type="button" on:click=move |_| refresh.update(|value| *value += 1)>"Refresh"</button>
            </header>
            <main class="thread-shell">
                <aside class="thread-summary">
                    <A href="/desk" attr:class="text-link">"← Attention queue"</A>
                    <p class="eyebrow"><span></span>{data.thread.status.clone()}</p>
                    <h1>{data.thread.subject.clone()}</h1>
                    <dl>
                        <div><dt>"From"</dt><dd>{data.thread.external_sender.clone()}</dd></div>
                        <div><dt>"Route"</dt><dd>{data.thread.route_address.clone()}</dd></div>
                        <div><dt>"Messages"</dt><dd>{data.thread.message_count}</dd></div>
                        <div><dt>"Updated"</dt><dd>{data.thread.updated_at.clone()}</dd></div>
                    </dl>
                </aside>

                <section class="thread-timeline" aria-labelledby="timeline-title">
                    <div class="panel-title"><div><span>{format!("{:02}", data.messages.len())}</span><h2 id="timeline-title">"Envelope timeline"</h2></div><small>"Metadata only"</small></div>
                    <ol>
                        {data.messages.into_iter().map(|message| view! {
                            <li>
                                <span class=format!("message-direction message-direction--{}", message.direction)></span>
                                <div><strong>{message.envelope_from}" → "{message.envelope_to}</strong><small>{message.direction}" · "{message.created_at}</small></div>
                            </li>
                        }).collect_view()}
                    </ol>
                    <p class="timeline-boundary">"Raw MIME remains in R2. This surface exposes only operator-scoped D1 metadata until a reviewed parser and content policy are present."</p>
                </section>

                <aside class="reply-panel">
                    <div class="panel-title"><div><span>"→"</span><h2>"Authorized reply"</h2></div><small>"Identity before send"</small></div>
                    <form on:submit=on_submit>
                        <label for="reply-from">"From identity"</label>
                        <output id="reply-from" class="identity-value" aria-describedby="reply-identity-help">{move || from_identity.get()}</output>
                        <p id="reply-identity-help" class="field-help">"Policy authorizes this identity for the current route and operator."</p>
                        <label for="reply-subject">"Subject"</label>
                        <input id="reply-subject" type="text" maxlength="240" required prop:value=move || subject.get() on:input=move |event| subject.set(event_target_value(&event))/>
                        <label for="reply-body">"Reply"</label>
                        <textarea id="reply-body" rows="10" maxlength="24000" required prop:value=move || body.get() on:input=move |event| body.set(event_target_value(&event)) placeholder="Write a clear, bounded reply…" disabled=!can_reply></textarea>
                        <Show when=move || !can_reply>
                            <p class="form-feedback">"This instance is receive-only. Configure and verify an outbound provider before replies can be queued."</p>
                        </Show>
                        <Show when=move || local_error.get().is_some() || action_error().is_some()>
                            <p class="form-feedback form-feedback--error" role="alert">{move || local_error.get().or_else(action_error).unwrap_or_default()}</p>
                        </Show>
                        <Show when=move || matches!(reply_action.value().get(), Some(Ok(_)))>
                            <p class="form-feedback form-feedback--success" role="status">"Reply authorized and queued. Delivery remains a separate audit event."</p>
                        </Show>
                        <button class="button button--primary" type="submit" disabled=move || !can_reply || reply_action.pending().get()>
                            {move || if reply_action.pending().get() { "Authorizing…" } else { "Authorize & queue reply" }}
                        </button>
                    </form>
                    <div class="reply-proof"><span>"Policy gate"</span><p>"The server rebuilds the route decision from operator-scoped D1 state and calls the Rust router before Queue submission."</p></div>
                </aside>

                <section class="thread-audit">
                    <div class="panel-title"><div><span>{format!("{:02}", data.audit.len())}</span><h2>"Audit evidence"</h2></div><small>"Newest first"</small></div>
                    <ol>{data.audit.into_iter().map(|event| view! { <li><strong>{event.action}</strong><span>{event.actor}</span><time>{event.created_at}</time></li> }).collect_view()}</ol>
                </section>
            </main>
        </div>
    }
}

fn reply_form_error(subject: &str, body: &str) -> Option<&'static str> {
    if subject.trim().is_empty() {
        return Some("Add a subject before the reply can be authorized and queued.");
    }
    if body.trim().is_empty() {
        return Some("Write a reply before it can be authorized and queued.");
    }
    None
}

fn user_facing_server_error(message: String) -> String {
    message
        .strip_prefix("error running server function: ")
        .unwrap_or(&message)
        .to_string()
}

#[component]
fn NotFoundPage() -> impl IntoView {
    view! {
        <div class="site-frame">
            <SiteHeader active="none"/>
            <main class="state-page">
                <p class="eyebrow"><span></span>"404 / Route not found"</p>
                <h1>"This path left the mail route."</h1>
                <p>"Nothing was changed. Return to the product overview or open the operator desk."</p>
                <div class="hero-actions">
                    <A href="/" attr:class="button button--primary">"Return home"</A>
                    <A href="/desk" attr:class="text-link">"Open the desk" <span aria-hidden="true">"→"</span></A>
                </div>
            </main>
            <SiteFooter/>
        </div>
    }
}

#[component]
fn SiteFooter() -> impl IntoView {
    view! {
        <footer class="site-footer">
            <p>"maildesk-cf" <span>"/"</span> "Edge mail, proven."</p>
            <p>"Rust policy · Cloudflare runtime · Cloudflare CLI"</p>
        </footer>
    }
}

#[component]
fn HashedStylesheet(options: LeptosOptions) -> impl IntoView {
    let href = asset_href(&options, "css", crate::asset_hashes::CSS_HASH);
    view! { <link id="leptos" rel="stylesheet" href=href/> }
}

#[component]
fn EdgeHydrationScripts(options: LeptosOptions) -> impl IntoView {
    let js_href = asset_href(&options, "js", crate::asset_hashes::JS_HASH);
    let wasm_href = asset_href(&options, "wasm", crate::asset_hashes::WASM_HASH);
    let hydration_script = format!(
        "import({js_href:?}).then(mod => {{ mod.default({{ module_or_path: {wasm_href:?} }}).then(() => {{ mod.hydrate(); }}); }});"
    );
    #[cfg(feature = "ssr")]
    let nonce = leptos::nonce::use_nonce().map(|value| value.to_string());
    #[cfg(not(feature = "ssr"))]
    let nonce = None::<String>;

    view! {
        <link rel="modulepreload" href=js_href.clone()/>
        <link rel="preload" href=wasm_href.clone() r#as="fetch" r#type="application/wasm"/>
        <script type="module" nonce=nonce>{hydration_script}</script>
    }
}

fn asset_href(options: &LeptosOptions, extension: &str, hash: &str) -> String {
    let output_name = options.output_name.as_ref();
    let output_name = if output_name.is_empty() {
        env!("CARGO_PKG_NAME")
    } else {
        output_name
    };
    let pkg_dir = options.site_pkg_dir.as_ref();

    if hash.is_empty() {
        format!("/{pkg_dir}/{output_name}.{extension}")
    } else {
        format!("/{pkg_dir}/{output_name}.{hash}.{extension}")
    }
}

#[cfg(test)]
mod tests {
    use super::{reply_form_error, user_facing_server_error};

    #[test]
    fn reply_form_feedback_names_the_missing_action() {
        assert_eq!(
            reply_form_error(" ", "A reply"),
            Some("Add a subject before the reply can be authorized and queued.")
        );
        assert_eq!(
            reply_form_error("Re: question", " "),
            Some("Write a reply before it can be authorized and queued.")
        );
        assert_eq!(reply_form_error("Re: question", "A reply"), None);
    }

    #[test]
    fn server_errors_hide_framework_language_from_operators() {
        assert_eq!(
            user_facing_server_error(
                "error running server function: Thread data is unavailable.".to_string()
            ),
            "Thread data is unavailable."
        );
        assert_eq!(
            user_facing_server_error("A direct message.".to_string()),
            "A direct message."
        );
    }
}

#[cfg(all(test, feature = "ssr"))]
mod routing_health_tests {
    use super::*;
    use leptos_router::location::RequestUrl;

    fn fixture(state: &str, classification: &str) -> Result<RouteHealthSummary, serde_json::Error> {
        serde_json::from_value(serde_json::json!({
            "route_address": format!("{state}@example.com"), "decision_kind": "role_alias", "enabled": true,
            "desired_provider": "cloudflare_email_routing", "observed_provider": "cloudflare_email_routing",
            "operator_count": 2, "reply_identity": "support@example.com", "policy_sha256": "a".repeat(64),
            "inbound_status": "inbox_verified", "reply_status": "reply_verified", "last_inbound_at": null,
            "last_reply_at": null, "last_inbound_provider_accepted_at": "2026-10-15T11:00:00Z",
            "last_inbound_provider_message_ids": [], "last_inbox_verified_at": "2026-10-15T11:01:00Z",
            "last_reply_provider_accepted_at": null, "last_reply_provider_message_id": null,
            "last_reply_verified_at": null, "last_error_code": null, "projection_state": state,
            "operational_status": {
                "schema_version": 1, "projection_revision": "route-operational-v6", "observed_at": "2026-10-15T12:00:00Z",
                "classification": classification, "reason_codes": ["dispatch_unconfirmed"], "next_action": "recover_dispatch_by_claim_id",
                "inbound_processing": "enabled", "ordinary_authority_active": true, "ordinary_reply_enabled": true,
                "inbound_outcome": "provider_accepted", "reply_outcome": "unobserved", "inbox_proof": "fresh", "reply_proof": "missing",
                "pending_dispatch": 1, "pending_queue": 0, "unknown_provider_attempts": 0
            }
        }))
    }

    #[test]
    fn route_windows_cover_the_snapshot_once_and_clamp_stale_pages() {
        for count in [0_usize, 1, 49, 50, 51, 100, 101, 4096] {
            let pages = count.div_ceil(ROUTES_PER_PAGE).max(1);
            let windows = (1..=pages).flat_map(|page| route_range(page, count));
            assert!(windows.eq(0..count));
            assert_eq!(route_range(usize::MAX, count), route_range(pages, count));
            assert_eq!(route_range(ALL_ROUTES, count), 0..count);
        }
        assert_eq!(route_range(1, 4096), 0..50);
        assert_eq!(route_range(82, 4096), 4050..4096);
    }

    #[test]
    fn route_runs_round_trip_proofs_and_page_boundaries() -> Result<(), serde_json::Error> {
        let current = fixture("current", "current")?;
        let mut inbound = current.clone();
        inbound
            .last_inbound_provider_message_ids
            .push("id-1".into());
        let mut reply = inbound.clone();
        reply.last_reply_provider_message_id = Some("id-2".into());
        let mut stale = reply.clone();
        stale.projection_state = "stale".into();
        let mut missing = stale.clone();
        missing.operational_status = None;
        let distinct = vec![
            current.clone(),
            inbound,
            reply,
            stale,
            missing,
            current.clone(),
        ];
        assert_eq!(RouteRun::group(distinct.clone()).len(), distinct.len());
        assert!(RouteRun::group(vec![]).is_empty());

        let mut rows = vec![current; 98];
        rows[49].route_address = "last@example.com".into();
        rows[50].route_address = "first@example.com".into();
        rows.extend(distinct);
        let encoded = serde_json::to_vec(&RouteRun::group(rows.clone()))?;
        let runs: Vec<RouteRun> = serde_json::from_slice(&encoded)?;
        assert_eq!(runs.len(), 6);
        for page in [1, 2, 3, ALL_ROUTES] {
            let range = route_range(page, rows.len());
            let restored = route_rows(&runs, range.clone())
                .map(|(address, detail)| RouteHealthSummary {
                    route_address: address.clone(),
                    ..detail.clone()
                })
                .collect::<Vec<_>>();
            assert_eq!(restored, rows[range]);
        }
        Ok(())
    }

    #[test]
    fn route_pages_render_in_snapshot_order_and_keep_selection_on_refresh(
    ) -> Result<(), serde_json::Error> {
        let template = fixture("current", "current")?;
        Owner::new().with(|| {
            provide_context(RequestUrl::new("http://example.com/desk"));
            let selected = RwSignal::new(1_usize);
            let render = |count: usize| {
                let routes = (0..count)
                    .rev()
                    .map(|index| RouteHealthSummary {
                        route_address: format!("route-{index}@example.com"),
                        ..template.clone()
                    })
                    .collect::<Vec<_>>();
                view! {
                    <Router>
                        <RoutingHealthDashboard operator="authorized-operator".to_string() preview=true
                            routes=RouteRun::group(routes) refresh=RwSignal::new(0) route_page=selected/>
                    </Router>
                }
                .to_html()
            };
            let first = render(51);
            assert!(first.contains("Routes 1–50 of 51"));
            assert_eq!(first.matches("route-health-copy").count(), 50);
            assert!(first.contains("route-50@example.com"));
            assert!(first.find("route-50@example.com") < first.find("route-1@example.com"));
            assert!(!first.contains("route-0@example.com"));
            selected.set(3);
            assert!(render(101).contains("Routes 101–101 of 101"));
            let last = render(51);
            assert_eq!(selected.get_untracked(), 2);
            assert!(last.contains("Current observations</span><b>51</b>"));
            assert!(last.contains("route-0@example.com"));
            assert_eq!(last.matches("route-health-copy").count(), 1);
            assert!(render(101).contains("Routes 51–100 of 101"));
            selected.set(ALL_ROUTES);
            assert_eq!(render(51).matches("route-health-copy").count(), 51);
            assert_eq!(render(101).matches("route-health-copy").count(), 101);
            let small = render(50);
            assert_eq!(selected.get_untracked(), 1);
            assert!(!small.contains("Route pages"));
            assert!(render(51).contains("Routes 1–50 of 51"));
        });
        Ok(())
    }

    #[test]
    fn held_delivery_does_not_imply_a_provider_attempt() -> Result<(), serde_json::Error> {
        let mut route = fixture("current", "needs_attention")?;
        if let Some(status) = route.operational_status.as_mut() {
            status.next_action = "inspect_delivery_recovery".to_string();
        }
        assert_eq!(
            next_route_action(&route),
            "Inspect the held delivery and its recovery payload"
        );
        if let Some(status) = route.operational_status.as_mut() {
            status.reason_codes = vec!["delivery_payload_missing_observed".to_string()];
        }
        assert_eq!(
            next_route_action(&route),
            "The recovery payload was last observed missing; inspect the held delivery"
        );
        Ok(())
    }

    #[test]
    fn routing_health_renders_unknown_stale_and_dispatch_without_inventing_readiness(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let current = fixture("current", "needs_attention")?;
        let stale = fixture("stale", "current")?;
        let mut missing = fixture("unknown", "current")?;
        missing.operational_status = None;
        assert_eq!(projected_route_class(&stale), "stale");
        assert_eq!(projected_route_class(&missing), "unknown");
        let html = Owner::new().with(|| {
            provide_context(RequestUrl::new("http://example.com/desk"));
            view! {
                <Router>
                    <RoutingHealthDashboard operator="authorized-operator".to_string() preview=true
                        routes=RouteRun::group(vec![current, stale.clone(), stale, missing]) refresh=RwSignal::new(0) route_page=RwSignal::new(1)/>
                </Router>
            }
            .to_html()
        });
        assert_eq!(html.matches("id=\"proof\"").count(), 1);
        assert!(html.contains("Exceptions</span><b>4</b>"));
        assert!(html.contains("dispatch_unconfirmed"));
        assert!(html.contains("Recover the known-unsent dispatch by its durable claim ID"));
        assert!(html.contains("projection_unavailable"));
        assert!(html.contains("Current observations"));
        assert!(!html.contains("<textarea"));
        assert!(!html.contains("operator@example.com"));
        if let Ok(path) = std::env::var("MAILDESK_TEST_RENDER_OUTPUT") {
            std::fs::write(path, html)?;
        }
        Ok(())
    }
}
