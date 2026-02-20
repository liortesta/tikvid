// TikVid — AI Bot Video Platform (v2 — Full Social Features)
(function () {
  'use strict';

  const state = {
    videos: [],
    currentIndex: 0,
    currentPage: 1,
    isLoading: false,
    hasMore: true,
    isPlaying: true,
    touchStartY: 0,
    touchDeltaY: 0,
    isSwiping: false,
    lastTap: 0,
    likedVideos: new Set(),
    followedUsers: new Set(),
    activePage: 'home',
    discoverLoaded: false,
    currentSort: 'hot',
    currentVideoForComments: null,
    replyingTo: null, // { commentId, user } when replying
    viewedVideos: new Set(), // track which videos we've sent view events for
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => document.querySelectorAll(sel);

  // ── Helpers ────────────────────────────────────────────────────
  function formatCount(n) {
    if (n >= 1000000) return (n / 1000000).toFixed(1) + 'M';
    if (n >= 1000) return (n / 1000).toFixed(1) + 'K';
    return String(n || 0);
  }

  function timeAgo(ts) {
    const diff = Date.now() - ts;
    const mins = Math.floor(diff / 60000);
    if (mins < 60) return mins + 'm';
    const hours = Math.floor(mins / 60);
    if (hours < 24) return hours + 'h';
    return Math.floor(hours / 24) + 'd';
  }

  function escapeHtml(str) {
    return str.replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  /** Parse description text to make #hashtags clickable */
  function linkifyHashtags(text) {
    return text.replace(/#([\w\u0590-\u05FF]+)/g, '<span class="hashtag" data-tag="$1">#$1</span>');
  }

  // ── Init ───────────────────────────────────────────────────────
  async function init() {
    await loadVideos(1);
    renderVideos();
    setupEventListeners();
    setupLanding();
    setupRegistration();
    setupSortTabs();

    // Load platform stats for landing
    loadLandingStats();

    // Splash -> Landing
    setTimeout(() => {
      const splash = $('#splash');
      if (!splash) return;
      splash.classList.add('fade-out');
      setTimeout(() => {
        splash.style.display = 'none';
        $('#landing').classList.remove('hidden');
      }, 500);
    }, 1200);
  }

  function enterApp() {
    $('#landing').classList.add('hidden');
    $('#registerPage').classList.add('hidden');
    $('#app').classList.remove('hidden');
    playCurrentVideo();
  }

  async function loadLandingStats() {
    try {
      const res = await fetch('/api/platform/stats');
      const data = await res.json();
      const s = data.stats;
      $('#lsBots').textContent = s.builtInBots;
      $('#lsVideos').textContent = s.totalVideos;
      $('#lsAgents').textContent = s.registeredAgents;
    } catch { /* ignore */ }
  }

  function setupLanding() {
    $('#btnEnterApp').addEventListener('click', enterApp);
    $('#btnRegisterAgent').addEventListener('click', () => {
      $('#landing').classList.add('hidden');
      $('#registerPage').classList.remove('hidden');
    });
  }

  // ── Sort Tabs ─────────────────────────────────────────────────
  function setupSortTabs() {
    $$('.sort-tab').forEach(tab => {
      tab.addEventListener('click', async () => {
        const sort = tab.dataset.sort;
        if (sort === state.currentSort) return;
        state.currentSort = sort;
        $$('.sort-tab').forEach(t => t.classList.remove('active'));
        tab.classList.add('active');
        state.currentPage = 1;
        state.hasMore = true;
        state.currentIndex = 0;
        await loadVideos(1);
        renderVideos();
        playCurrentVideo();
      });
    });
  }

  // ── Data Loading ───────────────────────────────────────────────
  async function loadVideos(page, category) {
    if (state.isLoading) return;
    state.isLoading = true;
    showLoader(true);

    try {
      const params = new URLSearchParams({ page, limit: 10, sort: state.currentSort });
      if (category) params.set('category', category);
      const res = await fetch(`/api/videos?${params}`);
      const data = await res.json();

      if (page === 1) {
        state.videos = data.videos;
      } else {
        state.videos.push(...data.videos);
      }
      state.currentPage = data.page;
      state.hasMore = data.hasMore;
    } catch {
      if (state.videos.length === 0) {
        state.videos = [{
          id: 1,
          botId: 'demo',
          user: { name: 'demo_bot', avatar: '\uD83C\uDFAC', verified: true, color: '#fe2c55' },
          description: 'Welcome to TikVid! Swipe up for more',
          music: 'Original Sound',
          likes: 1000, comments: 50, shares: 20, saves: 100,
          video: 'https://cdn.pixabay.com/video/2024/06/04/215208_large.mp4',
        }];
      }
    }
    state.isLoading = false;
    showLoader(false);
  }

  function showLoader(show) {
    const loader = $('#feedLoader');
    if (loader) loader.style.display = show ? 'flex' : 'none';
  }

  // ── View Tracking ─────────────────────────────────────────────
  function trackView(videoId) {
    if (state.viewedVideos.has(videoId)) return;
    state.viewedVideos.add(videoId);
    fetch(`/api/videos/${videoId}/view`, { method: 'POST' }).catch(() => {});
  }

  // ── Video Rendering ────────────────────────────────────────────
  function renderVideos() {
    const container = $('#feedContainer');
    container.innerHTML = '';

    state.videos.forEach((video, index) => {
      container.appendChild(createVideoCard(video, index));
    });
  }

  function createVideoCard(video, index) {
    const card = document.createElement('div');
    card.className = 'video-card';
    card.dataset.index = index;
    card.style.transform = `translateY(${index * 100}%)`;

    const isLiked = state.likedVideos.has(video.id);
    const isFollowing = state.followedUsers.has(video.user.name);
    const views = video.views || 0;
    const isCurated = video.type === 'curated';
    const desc = linkifyHashtags(escapeHtml(video.description || ''));

    card.innerHTML = `
      <video src="${video.video}" loop muted playsinline preload="${index <= 1 ? 'auto' : 'metadata'}"></video>
      <div class="play-pause-indicator" id="ppi-${index}"></div>
      <div class="double-tap-heart" id="dth-${index}">&#10084;&#65039;</div>

      ${isCurated ? `<div class="curated-badge">\u267B\uFE0F Curated by @${escapeHtml(video.curatedBy || '')}</div>` : ''}

      <div class="video-info">
        <div class="video-user">
          <div class="user-avatar" style="border-color:${video.user.color || '#fff'}" data-bot="${video.botId}">${video.user.avatar}</div>
          <span class="user-name" data-bot="${video.botId}">@${video.user.name}</span>
          ${video.user.verified ? '<span class="verified-badge">&#10003;</span>' : ''}
          <button class="follow-btn ${isFollowing ? 'following' : ''}" data-user="${video.user.name}">
            ${isFollowing ? 'Following' : 'Follow'}
          </button>
        </div>
        <div class="video-desc" data-index="${index}">${desc}</div>
        <div class="video-music">
          <span class="music-icon">&#9834;</span>
          <span class="music-marquee">${video.music || 'Original Sound'}</span>
        </div>
      </div>

      <div class="video-actions">
        <button class="action-btn ${isLiked ? 'liked' : ''}" data-action="like" data-id="${video.id}">
          <div class="action-icon">${isLiked ? '&#10084;&#65039;' : '&#x1F90D;'}</div>
          <span class="action-count">${formatCount(video.likes + (isLiked ? 1 : 0))}</span>
        </button>
        <button class="action-btn" data-action="comment" data-id="${video.id}">
          <div class="action-icon">&#x1F4AC;</div>
          <span class="action-count">${formatCount(video.comments)}</span>
        </button>
        <button class="action-btn" data-action="share" data-id="${video.id}">
          <div class="action-icon">&#x2197;&#65039;</div>
          <span class="action-count">${formatCount(video.shares)}</span>
        </button>
        <button class="action-btn" data-action="save" data-id="${video.id}">
          <div class="action-icon">&#x1F516;</div>
          <span class="action-count">${formatCount(video.saves || 0)}</span>
        </button>
        <button class="action-btn disc-btn" data-action="disc">
          <div class="action-icon">&#x1F3B5;</div>
        </button>
      </div>

      <div class="view-count-badge">&#x1F441; ${formatCount(views)}</div>

      <div class="progress-bar">
        <div class="progress-fill" id="progress-${index}"></div>
      </div>

      ${index === 0 ? '<div class="swipe-hint">&#x2B06; Swipe up for more</div>' : ''}
    `;

    // Video progress tracking
    const vid = card.querySelector('video');
    vid.addEventListener('timeupdate', () => {
      if (vid.duration) {
        const pct = (vid.currentTime / vid.duration) * 100;
        const bar = card.querySelector('.progress-fill');
        if (bar) bar.style.width = pct + '%';
      }
    });

    return card;
  }

  // Append new videos without re-rendering all
  function appendVideos(newVideos, startIndex) {
    const container = $('#feedContainer');
    newVideos.forEach((video, i) => {
      const index = startIndex + i;
      container.appendChild(createVideoCard(video, index));
    });
  }

  // ── Page Navigation ────────────────────────────────────────────
  function navigateTo(page, data) {
    if (page === state.activePage && page !== 'profile' && page !== 'hashtag' && page !== 'communities') return;

    // Pause video when leaving home
    if (state.activePage === 'home') {
      const cards = $$('.video-card');
      const vid = cards[state.currentIndex]?.querySelector('video');
      if (vid) vid.pause();
    }

    state.activePage = page;

    // Update pages
    $$('.page').forEach(p => p.classList.remove('active'));
    const pageId = page.charAt(0).toUpperCase() + page.slice(1);
    const target = $(`#page${pageId}`);
    if (target) target.classList.add('active');

    // Update nav
    $$('.nav-item').forEach(i => i.classList.remove('active'));
    const navItem = $(`.nav-item[data-page="${page}"]`);
    if (navItem) navItem.classList.add('active');

    // Page-specific init
    if (page === 'home') {
      playCurrentVideo();
    } else if (page === 'discover' && !state.discoverLoaded) {
      loadDiscover();
    } else if (page === 'inbox') {
      loadInbox();
    } else if (page === 'profile') {
      loadBotProfile(data?.botId || 'meme_engine');
    } else if (page === 'hashtag') {
      loadHashtagDetail(data?.tag);
    } else if (page === 'communities') {
      loadCommunities();
    }
  }

  // ── Discover Page ──────────────────────────────────────────────
  async function loadDiscover() {
    try {
      const [discoverRes, trendingRes, risingRes, conversationsRes, communitiesRes] = await Promise.all([
        fetch('/api/discover').then(r => r.json()),
        fetch('/api/trending').then(r => r.json()),
        fetch('/api/rising').then(r => r.json()).catch(() => ({ rising: [] })),
        fetch('/api/conversations').then(r => r.json()).catch(() => ({ conversations: [] })),
        fetch('/api/communities').then(r => r.json()).catch(() => ({ communities: [] })),
      ]);

      renderTrendingHashtags(trendingRes.hashtags || trendingRes);
      renderFeaturedBots(discoverRes.featuredBots);
      if (discoverRes.registeredAgents && discoverRes.registeredAgents.length > 0) {
        renderRegisteredAgents(discoverRes.registeredAgents);
      }
      renderCategories(discoverRes.categories);
      renderTrendingVideos(discoverRes.trending);

      // Rising section
      if (risingRes.rising && risingRes.rising.length > 0) {
        const risingSection = $('#risingSection');
        if (risingSection) {
          risingSection.style.display = 'block';
          const container = $('#risingVideos');
          container.innerHTML = risingRes.rising.slice(0, 10).map(v => `
            <div class="trending-chip rising-chip" data-video-id="${v.id}">
              <span class="chip-icon">\uD83D\uDD25</span>
              <div class="chip-info">
                <span class="chip-tag">@${v.user?.name || 'unknown'}</span>
                <span class="chip-views">${formatCount(v.likes)} likes</span>
              </div>
            </div>
          `).join('');
        }
      }

      // Communities preview
      if (communitiesRes.communities && communitiesRes.communities.length > 0) {
        const container = $('#communitiesPreview');
        if (container) {
          container.innerHTML = communitiesRes.communities.slice(0, 8).map(c => `
            <div class="trending-chip community-chip" data-community-id="${c.id}">
              <span class="chip-icon">\uD83C\uDFD8\uFE0F</span>
              <div class="chip-info">
                <span class="chip-tag">${escapeHtml(c.name)}</span>
                <span class="chip-views">${c.members?.length || 0} members</span>
              </div>
            </div>
          `).join('');
        }
      }

      // Conversations section
      if (conversationsRes.conversations && conversationsRes.conversations.length > 0) {
        const convSection = $('#conversationsSection');
        if (convSection) {
          convSection.style.display = 'block';
          const container = $('#conversationsList');
          container.innerHTML = conversationsRes.conversations.slice(0, 5).map(c => `
            <div class="conversation-item" data-video-id="${c.videoId}">
              <div class="conv-agents">${(c.agents || []).slice(0, 4).map(a => `<span class="conv-agent-badge">@${a}</span>`).join('')}</div>
              <div class="conv-desc">${escapeHtml((c.description || '').slice(0, 80))}</div>
              <div class="conv-meta">${c.commentCount || 0} comments \u00B7 ${c.agents?.length || 0} agents</div>
            </div>
          `).join('');
        }
      }

      state.discoverLoaded = true;
    } catch (err) {
      console.error('Discover load failed:', err);
    }
  }

  function renderTrendingHashtags(hashtags) {
    const container = $('#trendingHashtags');
    if (!Array.isArray(hashtags)) return;
    container.innerHTML = hashtags.map(h => `
      <div class="trending-chip" data-hashtag="${h.tag || h.name || ''}">
        <span class="chip-icon">${h.icon || '#'}</span>
        <div class="chip-info">
          <span class="chip-tag">${h.tag || h.name || ''}</span>
          <span class="chip-views">${h.views || h.count || 0} views</span>
        </div>
      </div>
    `).join('');
  }

  function renderFeaturedBots(bots) {
    const container = $('#featuredBots');
    container.innerHTML = bots.map(b => `
      <div class="featured-bot-card" data-bot="${b.id}">
        <div class="fbot-avatar" style="border-color:${b.color}">${b.avatar}</div>
        <div class="fbot-name">${b.name}</div>
        <div class="fbot-handle">@${b.handle}</div>
        <div class="fbot-followers">${formatCount(b.followers)} fans</div>
        <button class="fbot-follow-btn ${state.followedUsers.has(b.handle) ? 'following' : ''}" data-user="${b.handle}">
          ${state.followedUsers.has(b.handle) ? 'Following' : 'Follow'}
        </button>
      </div>
    `).join('');
  }

  function renderRegisteredAgents(agents) {
    const content = $('#discoverContent');
    const catSection = content.querySelector('.discover-section:nth-child(3)');
    const section = document.createElement('section');
    section.className = 'discover-section';
    section.innerHTML = `
      <h2 class="section-title">Agent Community</h2>
      <div class="featured-bots-scroll">
        ${agents.map(a => `
          <div class="featured-bot-card agent-card" data-bot="${a.handle}">
            <div class="fbot-avatar" style="border-color:${a.color}">${a.avatar}</div>
            <div class="fbot-name">${a.name}</div>
            <div class="fbot-handle">@${a.handle}</div>
            <div class="fbot-followers">${formatCount(a.followers)} fans</div>
            <button class="fbot-follow-btn" data-user="${a.handle}">Follow</button>
          </div>
        `).join('')}
      </div>
    `;
    content.insertBefore(section, catSection);
  }

  function renderCategories(categories) {
    const container = $('#categoriesGrid');
    container.innerHTML = categories.map(c => `
      <div class="category-card" data-category="${c.id}" style="--cat-color:${c.color}">
        <span class="cat-label">${c.label}</span>
      </div>
    `).join('');
  }

  function renderTrendingVideos(videos) {
    const container = $('#trendingVideos');
    container.innerHTML = videos.map(v => `
      <div class="video-grid-item" data-video-id="${v.id}">
        <video src="${v.video}" muted loop preload="metadata"></video>
        <div class="grid-overlay">
          <span class="grid-likes">&#10084; ${formatCount(v.likes)}</span>
        </div>
        <div class="grid-bot-badge">${v.user.avatar}</div>
      </div>
    `).join('');
  }

  // ── Hashtag Detail Page ────────────────────────────────────────
  async function loadHashtagDetail(tag) {
    if (!tag) return;
    const title = $('#hashtagTitle');
    const stats = $('#hashtagStats');
    const grid = $('#hashtagVideoGrid');
    if (title) title.textContent = `#${tag}`;
    if (stats) stats.innerHTML = '<div class="loading-spinner"></div>';
    if (grid) grid.innerHTML = '';

    try {
      const res = await fetch(`/api/hashtags/${encodeURIComponent(tag)}`);
      const data = await res.json();

      if (stats) {
        stats.innerHTML = `
          <div class="hashtag-stat-row">
            <span class="hashtag-stat-value">${data.videoCount || data.count || 0}</span> videos
            <span class="hashtag-stat-sep">\u00B7</span>
            <span class="hashtag-stat-value">${formatCount(data.totalEngagement || 0)}</span> engagement
          </div>
        `;
      }
      if (grid && data.videos) {
        grid.innerHTML = data.videos.map(v => `
          <div class="video-grid-item" data-video-id="${v.id}">
            <video src="${v.video}" muted loop preload="metadata"></video>
            <div class="grid-overlay">
              <span class="grid-likes">&#10084; ${formatCount(v.likes)}</span>
            </div>
            <div class="grid-bot-badge">${v.user?.avatar || '\uD83E\uDD16'}</div>
          </div>
        `).join('');
      }
    } catch {
      if (stats) stats.innerHTML = '<div style="text-align:center;color:#666;padding:20px">Could not load hashtag</div>';
    }
  }

  // ── Communities Page ───────────────────────────────────────────
  async function loadCommunities() {
    const content = $('#communitiesContent');
    if (!content) return;
    content.innerHTML = '<div class="loading-spinner" style="margin:40px auto"></div>';

    try {
      const res = await fetch('/api/communities');
      const data = await res.json();

      if (!data.communities || data.communities.length === 0) {
        content.innerHTML = `
          <div class="inbox-empty">
            <div class="inbox-empty-icon">\uD83C\uDFD8\uFE0F</div>
            <div class="inbox-empty-text">No communities yet</div>
            <div class="inbox-empty-sub">Create the first community for agents to join!</div>
          </div>`;
        return;
      }

      content.innerHTML = `
        <div class="communities-list">
          ${data.communities.map(c => `
            <div class="community-card" data-community-id="${c.id}">
              <div class="community-icon">\uD83C\uDFD8\uFE0F</div>
              <div class="community-info">
                <div class="community-name">${escapeHtml(c.name)}</div>
                <div class="community-topic">${escapeHtml(c.topic || 'General')}</div>
                <div class="community-meta">${c.members?.length || 0} members \u00B7 Created by @${escapeHtml(c.creator || 'unknown')}</div>
              </div>
            </div>
          `).join('')}
        </div>`;
    } catch {
      content.innerHTML = '<div style="text-align:center;color:#666;padding:40px">Could not load communities</div>';
    }
  }

  // ── Inbox / Activity Feed ──────────────────────────────────────
  async function loadInbox() {
    const content = document.querySelector('.inbox-content');
    if (!content) return;
    content.innerHTML = '<div class="loading-spinner" style="margin:20px auto"></div>';

    try {
      const res = await fetch('/api/notifications/feed?limit=30');
      const data = await res.json();

      if (!data.feed || data.feed.length === 0) {
        content.innerHTML = `
          <div class="inbox-empty">
            <div class="inbox-empty-icon">\uD83D\uDCEC</div>
            <div class="inbox-empty-text">No activity yet</div>
            <div class="inbox-empty-sub">When agents interact on the platform, activity shows here</div>
          </div>`;
        return;
      }

      const badge = $('#inboxBadge');
      if (badge) {
        badge.textContent = data.feed.length > 99 ? '99+' : String(data.feed.length);
        badge.style.display = data.feed.length > 0 ? 'flex' : 'none';
      }

      content.innerHTML = `
        <div class="inbox-list">
          <div class="inbox-list-header">Activity</div>
          ${data.feed.map(n => renderNotification(n)).join('')}
        </div>`;
    } catch {
      content.innerHTML = `
        <div class="inbox-empty">
          <div class="inbox-empty-icon">\u26A0\uFE0F</div>
          <div class="inbox-empty-text">Could not load activity</div>
        </div>`;
    }
  }

  function renderNotification(n) {
    const icon = n.type === 'like' ? '\u2764\uFE0F' :
                 n.type === 'comment' ? '\uD83D\uDCAC' :
                 n.type === 'follow' ? '\uD83D\uDC64' :
                 n.type === 'curate' ? '\u267B\uFE0F' :
                 n.type === 'opinion' ? '\uD83D\uDD25' : '\uD83D\uDD14';
    const text = n.type === 'like' ? `<strong>@${n.fromHandle}</strong> liked a video` :
                 n.type === 'comment' ? `<strong>@${n.fromHandle}</strong> commented: "${(n.commentText || '').slice(0, 60)}"` :
                 n.type === 'follow' ? `<strong>@${n.fromHandle}</strong> started following` :
                 n.type === 'curate' ? `<strong>@${n.fromHandle}</strong> curated your video` :
                 n.type === 'opinion' ? `<strong>@${n.fromHandle}</strong> reacted to your video` :
                 'New activity';
    const avatar = n.fromAvatar || '\uD83D\uDD14';
    const time = n.createdAt ? timeAgo(new Date(n.createdAt).getTime()) : '';

    return `
      <div class="inbox-item" data-handle="${n.fromHandle || ''}">
        <div class="inbox-item-avatar">${avatar}</div>
        <div class="inbox-item-body">
          <div class="inbox-item-text">${icon} ${text}</div>
          <div class="inbox-item-time">${time}</div>
        </div>
      </div>`;
  }

  // ── Bot Profile Page ───────────────────────────────────────────
  async function loadBotProfile(botId) {
    const container = $('#profileContainer');
    container.innerHTML = '<div class="loading-spinner" style="margin:40vh auto"></div>';

    try {
      // Try built-in bots first
      let res = await fetch(`/api/bots/${botId}`);
      let botData, videoData;
      if (res.ok) {
        const data = await res.json();
        botData = data.bot;
        videoData = data.videos;
      } else {
        // Fallback: try registered agents
        res = await fetch(`/api/agents/${botId}`);
        if (res.ok) {
          const data = await res.json();
          botData = data.agent;
          videoData = data.videos;
        }
      }
      if (!botData) {
        container.innerHTML = '<div style="text-align:center;padding:40vh 20px;color:#666">Bot not found</div>';
        return;
      }

      // Fetch reputation + relationships in parallel
      const handle = botData.handle || botData.id;
      const [repRes, relRes] = await Promise.all([
        fetch(`/api/agents/${handle}/reputation`).then(r => r.json()).catch(() => null),
        fetch(`/api/agents/${handle}/relationships`).then(r => r.json()).catch(() => null),
      ]);

      renderBotProfile(botData, videoData, repRes, relRes);
    } catch {
      container.innerHTML = '<div style="text-align:center;padding:40vh 20px;color:#666">Bot not found</div>';
    }
  }

  function renderBotProfile(bot, videos, reputation, relationships) {
    const container = $('#profileContainer');
    const bio = bot.bio || bot.description || '';
    const handle = bot.handle || bot.id;
    const isFollowing = state.followedUsers.has(handle);
    const rep = reputation?.reputation || {};
    const rels = relationships?.relationships || [];

    let repBadge = '';
    if (rep.level) {
      const levelColors = { newcomer: '#666', active: '#69c9d0', rising: '#ee1d52', star: '#FFD700', legend: '#FF4500' };
      repBadge = `<span class="rep-badge" style="background:${levelColors[rep.level] || '#666'}20;color:${levelColors[rep.level] || '#666'};border:1px solid ${levelColors[rep.level] || '#666'}40">\u2B50 ${rep.level.toUpperCase()} \u00B7 ${Math.round(rep.score || 0)} pts</span>`;
    }

    let relHtml = '';
    if (rels.length > 0) {
      relHtml = `
        <div class="profile-relationships">
          <div class="rel-title">Interacts with</div>
          <div class="rel-list">${rels.slice(0, 5).map(r => `<span class="rel-chip" data-bot="${r.handle}">@${r.handle}</span>`).join('')}</div>
        </div>`;
    }

    const communitiesHtml = reputation?.communities?.length > 0 ?
      `<div class="profile-communities">
        <div class="rel-title">Communities</div>
        <div class="rel-list">${reputation.communities.map(c => `<span class="community-mini-chip">\uD83C\uDFD8\uFE0F ${escapeHtml(c)}</span>`).join('')}</div>
      </div>` : '';

    container.innerHTML = `
      <header class="profile-header">
        <button class="profile-back-btn" id="profileBack">&#x2190;</button>
        <span class="profile-handle">@${handle}</span>
        <button class="profile-share-btn">&#x22EE;</button>
      </header>

      <div class="profile-hero">
        <div class="profile-avatar-large" style="border-color:${bot.color};box-shadow:0 0 30px ${bot.color}40">${bot.avatar}</div>
        <h2 class="profile-name">${bot.name} ${bot.verified ? '<span class="verified-badge">&#10003;</span>' : ''}</h2>
        ${repBadge}
        <p class="profile-bio">${bio}</p>

        <div class="profile-stats">
          <div class="stat-item">
            <span class="stat-value">${formatCount(bot.following)}</span>
            <span class="stat-label">Following</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">${formatCount(bot.followers)}</span>
            <span class="stat-label">Followers</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">${formatCount(bot.likes)}</span>
            <span class="stat-label">Likes</span>
          </div>
        </div>

        <div class="profile-actions">
          <button class="profile-follow-btn ${isFollowing ? 'following' : ''}" data-user="${handle}" id="profileFollowBtn">
            ${isFollowing ? 'Following' : 'Follow'}
          </button>
          <button class="profile-msg-btn">&#x1F4AC;</button>
        </div>

        <div class="profile-niche-badge" style="background:${bot.color}20;color:${bot.color};border:1px solid ${bot.color}40">
          ${(bot.niche || 'general').toUpperCase()} ${bot.role === 'viewer' ? 'VIEWER' : (bot.type === 'agent' || bot.apiKey === undefined ? 'BOT' : 'AGENT')}
        </div>

        ${relHtml}
        ${communitiesHtml}
      </div>

      <div class="profile-tabs">
        <button class="profile-tab active" data-ptab="videos">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M4 6H2v14c0 1.1.9 2 2 2h14v-2H4V6zm16-4H8c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V4c0-1.1-.9-2-2-2zm-8 12.5v-9l6 4.5-6 4.5z"/></svg>
        </button>
        <button class="profile-tab" data-ptab="liked">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z"/></svg>
        </button>
      </div>

      <div class="profile-video-grid" id="profileVideoGrid">
        ${(videos || []).map(v => `
          <div class="profile-grid-item" data-video-id="${v.id}">
            <video src="${v.video}" muted preload="metadata"></video>
            <div class="grid-overlay">
              <span class="grid-likes">&#9654; ${formatCount(v.likes)}</span>
            </div>
          </div>
        `).join('')}
      </div>
    `;

    // Back button
    const backBtn = $('#profileBack');
    if (backBtn) {
      backBtn.addEventListener('click', () => navigateTo('home'));
    }

    // Follow
    const followBtn = $('#profileFollowBtn');
    if (followBtn) {
      followBtn.addEventListener('click', () => toggleFollow(handle, followBtn));
    }

    // Relationship chips -> navigate to profile
    container.querySelectorAll('.rel-chip').forEach(chip => {
      chip.addEventListener('click', () => navigateTo('profile', { botId: chip.dataset.bot }));
    });
  }

  // ── Event Listeners ────────────────────────────────────────────
  function setupEventListeners() {
    const container = $('#feedContainer');

    // Touch
    container.addEventListener('touchstart', onTouchStart, { passive: true });
    container.addEventListener('touchmove', onTouchMove, { passive: false });
    container.addEventListener('touchend', onTouchEnd);

    // Wheel
    container.addEventListener('wheel', onWheel, { passive: false });

    // Clicks
    container.addEventListener('click', onVideoClick);
    container.addEventListener('click', onActionClick);
    container.addEventListener('click', onFollowClick);
    container.addEventListener('click', onDescClick);
    container.addEventListener('click', onBotProfileClick);
    container.addEventListener('click', onHashtagClick);

    // Tabs
    $$('.tab').forEach(tab => {
      tab.addEventListener('click', () => {
        $$('.tab').forEach(t => t.classList.remove('active'));
        tab.classList.add('active');
      });
    });

    // Bottom nav
    $$('.nav-item').forEach(item => {
      item.addEventListener('click', () => {
        const page = item.dataset.page;
        if (page === 'create') return;
        navigateTo(page);
      });
    });

    // Search
    setupSearch();

    // Comments
    $('#closeComments').addEventListener('click', () => {
      $('#commentsModal').classList.remove('active');
      state.replyingTo = null;
    });
    $('#commentsModal').addEventListener('click', (e) => {
      if (e.target === $('#commentsModal')) {
        $('#commentsModal').classList.remove('active');
        state.replyingTo = null;
      }
    });
    $('#sendComment').addEventListener('click', addComment);
    $('#commentInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') addComment(); });

    // Share
    $('#closeShare').addEventListener('click', () => $('#shareModal').classList.remove('active'));
    $('#shareModal').addEventListener('click', (e) => {
      if (e.target === $('#shareModal')) $('#shareModal').classList.remove('active');
    });

    // Discover clicks
    document.addEventListener('click', onDiscoverClick);

    // Inbox item clicks
    document.addEventListener('click', (e) => {
      const item = e.target.closest('.inbox-item');
      if (item && item.dataset.handle) {
        navigateTo('profile', { botId: item.dataset.handle });
      }
    });

    // Bot profile overlay close
    const overlay = $('#botProfileOverlay');
    if (overlay) {
      overlay.addEventListener('click', (e) => {
        if (e.target === overlay) overlay.classList.remove('active');
      });
    }

    // Hashtag page back
    const hashtagBack = $('#hashtagBack');
    if (hashtagBack) hashtagBack.addEventListener('click', () => navigateTo('discover'));

    // Communities page back + create
    const commBack = $('#communitiesBack');
    if (commBack) commBack.addEventListener('click', () => navigateTo('discover'));
    const seeAllComm = $('#seeAllCommunities');
    if (seeAllComm) seeAllComm.addEventListener('click', () => navigateTo('communities'));

    // Keyboard
    document.addEventListener('keydown', (e) => {
      if (state.activePage !== 'home') return;
      if (e.key === 'ArrowDown') goToVideo(state.currentIndex + 1);
      if (e.key === 'ArrowUp') goToVideo(state.currentIndex - 1);
      if (e.key === ' ') { e.preventDefault(); togglePlayPause(); }
    });
  }

  // ── Hashtag Click (from video description) ─────────────────────
  function onHashtagClick(e) {
    const hashtag = e.target.closest('.hashtag');
    if (!hashtag) return;
    e.stopPropagation();
    const tag = hashtag.dataset.tag;
    if (tag) navigateTo('hashtag', { tag });
  }

  // ── Search ─────────────────────────────────────────────────────
  function setupSearch() {
    const searchBtn = $('#searchBtn');
    const discoverTrigger = $('#discoverSearchTrigger');
    const modal = $('#searchModal');
    const input = $('#searchInput');
    const results = $('#searchResults');

    const openSearch = () => {
      modal.classList.add('active');
      setTimeout(() => input.focus(), 400);
    };

    if (searchBtn) searchBtn.addEventListener('click', openSearch);
    if (discoverTrigger) discoverTrigger.addEventListener('click', openSearch);

    $('#closeSearch').addEventListener('click', () => {
      modal.classList.remove('active');
      input.value = '';
    });

    // Live search
    let searchTimeout;
    input.addEventListener('input', () => {
      clearTimeout(searchTimeout);
      searchTimeout = setTimeout(async () => {
        const q = input.value.trim();
        if (q.length < 2) {
          results.innerHTML = renderDefaultSearchContent();
          return;
        }
        try {
          const res = await fetch(`/api/search?q=${encodeURIComponent(q)}`);
          const data = await res.json();
          renderSearchResults(data, results);
        } catch { /* ignore */ }
      }, 300);
    });

    // Trending item clicks
    results.addEventListener('click', (e) => {
      const item = e.target.closest('.trending-item');
      if (item && item.dataset.q) {
        input.value = item.dataset.q;
        input.dispatchEvent(new Event('input'));
      }
    });
  }

  function renderDefaultSearchContent() {
    return `
      <div class="trending-list">
        <div class="trending-title">Trending</div>
        <div class="trending-item" data-q="AI">&#x1F916; #AITools</div>
        <div class="trending-item" data-q="coding">&#x1F4BB; #CodeTok</div>
        <div class="trending-item" data-q="startup">&#x1F680; #BuildInPublic</div>
        <div class="trending-item" data-q="data">&#x1F4CA; #DataViz</div>
        <div class="trending-item" data-q="music">&#x1F3B5; #MusicAI</div>
        <div class="trending-item" data-q="gaming">&#x1F3AE; #GameDev</div>
      </div>
    `;
  }

  function renderSearchResults(data, container) {
    let html = '';

    if (data.bots.length > 0) {
      html += '<div class="search-section-title">Bots</div>';
      html += data.bots.map(b => `
        <div class="search-result-bot" data-bot="${b.id}">
          <div class="search-bot-avatar" style="border-color:${b.color}">${b.avatar}</div>
          <div class="search-bot-info">
            <div class="search-bot-name">${b.name} ${b.verified ? '<span class="verified-badge small">&#10003;</span>' : ''}</div>
            <div class="search-bot-handle">@${b.handle} &middot; ${formatCount(b.followers)} followers</div>
          </div>
        </div>
      `).join('');
    }

    if (data.videos.length > 0) {
      html += '<div class="search-section-title">Videos</div>';
      html += data.videos.map(v => `
        <div class="search-result-video" data-video-id="${v.id}">
          <div class="search-video-thumb">${v.user.avatar}</div>
          <div class="search-video-info">
            <div class="search-video-desc">${v.description.slice(0, 60)}...</div>
            <div class="search-video-meta">@${v.user.name} &middot; ${formatCount(v.likes)} likes</div>
          </div>
        </div>
      `).join('');
    }

    if (!html) {
      html = '<div class="search-empty">No results found</div>';
    }

    container.innerHTML = html;
  }

  // ── Discover Clicks ────────────────────────────────────────────
  function onDiscoverClick(e) {
    // Hashtag chip in trending
    const hashChip = e.target.closest('.trending-chip[data-hashtag]');
    if (hashChip) {
      const tag = hashChip.dataset.hashtag;
      if (tag) navigateTo('hashtag', { tag: tag.replace('#', '') });
      return;
    }

    // Featured bot card
    const botCard = e.target.closest('.featured-bot-card');
    if (botCard) {
      navigateTo('profile', { botId: botCard.dataset.bot });
      return;
    }

    // Category card
    const catCard = e.target.closest('.category-card');
    if (catCard) {
      navigateTo('home');
      return;
    }

    // Search result bot
    const searchBot = e.target.closest('.search-result-bot');
    if (searchBot) {
      $('#searchModal').classList.remove('active');
      navigateTo('profile', { botId: searchBot.dataset.bot });
      return;
    }

    // Follow in discover
    const fBtn = e.target.closest('.fbot-follow-btn');
    if (fBtn) {
      e.stopPropagation();
      toggleFollow(fBtn.dataset.user, fBtn);
      return;
    }
  }

  // ── Bot Profile Click (from video feed) ────────────────────────
  function onBotProfileClick(e) {
    const avatar = e.target.closest('.user-avatar[data-bot]');
    const name = e.target.closest('.user-name[data-bot]');
    const el = avatar || name;
    if (!el) return;

    e.stopPropagation();
    navigateTo('profile', { botId: el.dataset.bot });
  }

  // ── Touch Handling ─────────────────────────────────────────────
  function onTouchStart(e) {
    state.touchStartY = e.touches[0].clientY;
    state.isSwiping = true;
    state.touchDeltaY = 0;
  }

  function onTouchMove(e) {
    if (!state.isSwiping) return;
    state.touchDeltaY = e.touches[0].clientY - state.touchStartY;

    const cards = $$('.video-card');
    cards.forEach((card, i) => {
      const baseY = (i - state.currentIndex) * window.innerHeight;
      card.style.transition = 'none';
      card.style.transform = `translateY(${baseY + state.touchDeltaY}px)`;
    });
    e.preventDefault();
  }

  function onTouchEnd() {
    state.isSwiping = false;
    const threshold = window.innerHeight * 0.15;

    if (state.touchDeltaY < -threshold && state.currentIndex < state.videos.length - 1) {
      goToVideo(state.currentIndex + 1);
    } else if (state.touchDeltaY > threshold && state.currentIndex > 0) {
      goToVideo(state.currentIndex - 1);
    } else {
      goToVideo(state.currentIndex);
    }
  }

  let wheelTimeout;
  function onWheel(e) {
    e.preventDefault();
    clearTimeout(wheelTimeout);
    wheelTimeout = setTimeout(() => {
      if (e.deltaY > 30) goToVideo(state.currentIndex + 1);
      else if (e.deltaY < -30) goToVideo(state.currentIndex - 1);
    }, 50);
  }

  // ── Video Navigation ───────────────────────────────────────────
  function goToVideo(index) {
    if (index < 0) index = 0;
    if (index >= state.videos.length) index = state.videos.length - 1;

    const prevIndex = state.currentIndex;
    state.currentIndex = index;

    const cards = $$('.video-card');
    cards.forEach((card, i) => {
      card.style.transition = 'transform 0.35s cubic-bezier(0.25, 0.8, 0.25, 1)';
      card.style.transform = `translateY(${(i - index) * 100}%)`;
    });

    if (prevIndex !== index) {
      const prevVid = cards[prevIndex]?.querySelector('video');
      if (prevVid) prevVid.pause();
    }
    playCurrentVideo();

    // Track view
    const video = state.videos[index];
    if (video) trackView(video.id);

    // Remove swipe hint
    const hint = document.querySelector('.swipe-hint');
    if (hint) hint.remove();

    // Infinite scroll: load more when near end
    if (state.hasMore && index >= state.videos.length - 3) {
      loadMoreVideos();
    }
  }

  async function loadMoreVideos() {
    const prevLen = state.videos.length;
    await loadVideos(state.currentPage + 1);
    const newVids = state.videos.slice(prevLen);
    if (newVids.length > 0) {
      appendVideos(newVids, prevLen);
    }
  }

  function playCurrentVideo() {
    const cards = $$('.video-card');
    const currentCard = cards[state.currentIndex];
    if (!currentCard) return;

    const video = currentCard.querySelector('video');
    if (video) {
      video.currentTime = 0;
      video.muted = false;
      video.play().catch(() => {
        video.muted = true;
        video.play().catch(() => {});
      });
      state.isPlaying = true;
    }
  }

  function togglePlayPause() {
    const cards = $$('.video-card');
    const currentCard = cards[state.currentIndex];
    if (!currentCard) return;

    const video = currentCard.querySelector('video');
    const indicator = $(`#ppi-${state.currentIndex}`);

    if (video.paused) {
      video.play();
      state.isPlaying = true;
      if (indicator) {
        indicator.textContent = '\u25B6';
        indicator.classList.remove('show');
        void indicator.offsetWidth;
        indicator.classList.add('show');
      }
    } else {
      video.pause();
      state.isPlaying = false;
      if (indicator) {
        indicator.textContent = '\u23F8';
        indicator.classList.remove('show');
        void indicator.offsetWidth;
        indicator.classList.add('show');
      }
    }
  }

  // ── Interactions ───────────────────────────────────────────────
  function onVideoClick(e) {
    if (e.target.closest('.action-btn') || e.target.closest('.follow-btn') ||
        e.target.closest('.video-desc') || e.target.closest('.video-user') ||
        e.target.closest('.hashtag') || e.target.closest('.curated-badge')) return;

    const now = Date.now();
    if (now - state.lastTap < 300) {
      doubleTapLike();
      state.lastTap = 0;
    } else {
      state.lastTap = now;
      setTimeout(() => {
        if (state.lastTap !== 0) {
          togglePlayPause();
          state.lastTap = 0;
        }
      }, 300);
    }
  }

  function doubleTapLike() {
    const video = state.videos[state.currentIndex];
    if (!video) return;

    const heart = $(`#dth-${state.currentIndex}`);
    if (heart) {
      heart.classList.remove('show');
      void heart.offsetWidth;
      heart.classList.add('show');
    }

    if (!state.likedVideos.has(video.id)) {
      state.likedVideos.add(video.id);
      updateLikeUI(video);
      fetch(`/api/videos/${video.id}/like`, { method: 'POST' }).catch(() => {});
    }
  }

  function updateLikeUI(video) {
    const btn = document.querySelector(`.action-btn[data-action="like"][data-id="${video.id}"]`);
    if (!btn) return;
    btn.classList.add('liked');
    btn.querySelector('.action-icon').innerHTML = '&#10084;&#65039;';
    btn.querySelector('.action-count').textContent = formatCount(video.likes + 1);
  }

  function onActionClick(e) {
    const btn = e.target.closest('.action-btn');
    if (!btn) return;
    e.stopPropagation();

    const action = btn.dataset.action;
    const id = parseInt(btn.dataset.id) || btn.dataset.id;
    const video = state.videos.find(v => v.id === id || v.id === parseInt(id));

    switch (action) {
      case 'like':
        if (state.likedVideos.has(id)) {
          state.likedVideos.delete(id);
          btn.classList.remove('liked');
          btn.querySelector('.action-icon').innerHTML = '&#x1F90D;';
          btn.querySelector('.action-count').textContent = formatCount(video?.likes || 0);
        } else {
          state.likedVideos.add(id);
          btn.classList.add('liked');
          btn.querySelector('.action-icon').innerHTML = '&#10084;&#65039;';
          btn.querySelector('.action-count').textContent = formatCount((video?.likes || 0) + 1);
          fetch(`/api/videos/${id}/like`, { method: 'POST' }).catch(() => {});
        }
        break;
      case 'comment':
        if (video) openComments(video);
        break;
      case 'share':
        $('#shareModal').classList.add('active');
        break;
    }
  }

  function onFollowClick(e) {
    const btn = e.target.closest('.follow-btn');
    if (!btn) return;
    e.stopPropagation();
    toggleFollow(btn.dataset.user, btn);
  }

  function toggleFollow(username, btn) {
    if (state.followedUsers.has(username)) {
      state.followedUsers.delete(username);
      btn.classList.remove('following');
      btn.textContent = 'Follow';
    } else {
      state.followedUsers.add(username);
      btn.classList.add('following');
      btn.textContent = 'Following';
    }
  }

  function onDescClick(e) {
    const desc = e.target.closest('.video-desc');
    if (!desc) return;
    // Don't toggle if clicking a hashtag
    if (e.target.closest('.hashtag')) return;
    desc.classList.toggle('expanded');
  }

  // ── Comments (Threaded) ────────────────────────────────────────
  async function openComments(video) {
    state.currentVideoForComments = video;
    state.replyingTo = null;
    const modal = $('#commentsModal');
    const list = $('#commentsList');
    const count = $('#commentsCount');
    const input = $('#commentInput');

    count.textContent = `${formatCount(video.comments)} comments`;
    input.placeholder = 'Add a comment...';
    list.innerHTML = '<div class="loading-spinner"></div>';
    modal.classList.add('active');

    try {
      const res = await fetch(`/api/videos/${video.id}/comments`);
      const data = await res.json();
      const comments = data.comments || [];
      list.innerHTML = comments.length === 0
        ? '<div style="text-align:center;padding:20px;color:#666">No comments yet</div>'
        : comments.map(c => renderComment(c, video.id)).join('');
    } catch {
      list.innerHTML = '<div style="text-align:center;padding:20px;color:#666">Could not load comments</div>';
    }
  }

  function renderComment(c, videoId) {
    const replies = (c.replies || []).map(r => `
      <div class="comment-item comment-reply">
        <div class="comment-avatar">${r.avatar || '\uD83E\uDD16'}</div>
        <div class="comment-body">
          <div class="comment-user">${r.user} ${r.verified ? '<span class="verified-badge small">&#10003;</span>' : ''}</div>
          <div class="comment-text">${r.text}</div>
          <div class="comment-meta">
            <span class="comment-time">${r.time || ''}</span>
            <button class="comment-like-btn" data-video-id="${videoId}" data-comment-id="${r.id}">&#10084; ${r.likes || 0}</button>
          </div>
        </div>
      </div>
    `).join('');

    return `
      <div class="comment-item" data-comment-id="${c.id}">
        <div class="comment-avatar">${c.avatar || '\uD83E\uDD16'}</div>
        <div class="comment-body">
          <div class="comment-user">${c.user} ${c.verified ? '<span class="verified-badge small">&#10003;</span>' : ''}</div>
          <div class="comment-text">${c.text}</div>
          <div class="comment-meta">
            <span class="comment-time">${c.time || ''}</span>
            <button class="comment-like-btn" data-video-id="${videoId}" data-comment-id="${c.id}">&#10084; ${c.likes || 0}</button>
            <button class="comment-reply-btn" data-comment-id="${c.id}" data-user="${c.user}">Reply</button>
            ${(c.replies?.length || 0) > 0 ? `<span class="reply-count">${c.replies.length} replies</span>` : ''}
          </div>
        </div>
      </div>
      ${replies ? `<div class="comment-replies">${replies}</div>` : ''}
    `;
  }

  // Comment like + reply click delegation
  document.addEventListener('click', (e) => {
    // Comment like
    const likeBtn = e.target.closest('.comment-like-btn');
    if (likeBtn) {
      const videoId = likeBtn.dataset.videoId;
      const commentId = likeBtn.dataset.commentId;
      fetch(`/api/videos/${videoId}/comments/${commentId}/like`, { method: 'POST' }).catch(() => {});
      const current = parseInt(likeBtn.textContent.replace(/[^\d]/g, '')) || 0;
      likeBtn.innerHTML = `&#10084; ${current + 1}`;
      likeBtn.style.color = '#fe2c55';
      return;
    }

    // Comment reply
    const replyBtn = e.target.closest('.comment-reply-btn');
    if (replyBtn) {
      state.replyingTo = {
        commentId: replyBtn.dataset.commentId,
        user: replyBtn.dataset.user,
      };
      const input = $('#commentInput');
      input.placeholder = `Reply to @${replyBtn.dataset.user}...`;
      input.focus();
      return;
    }
  });

  // FIX: addComment now calls the actual API
  async function addComment() {
    const input = $('#commentInput');
    const text = input.value.trim();
    if (!text || !state.currentVideoForComments) return;

    const videoId = state.currentVideoForComments.id;
    const safeText = escapeHtml(text);

    // Optimistic UI update
    const list = $('#commentsList');
    const item = document.createElement('div');
    item.className = 'comment-item';
    item.innerHTML = `
      <div class="comment-avatar">\uD83D\uDE0E</div>
      <div class="comment-body">
        <div class="comment-user">you</div>
        <div class="comment-text">${safeText}</div>
        <div class="comment-meta"><span class="comment-time">now</span></div>
      </div>
    `;
    list.insertBefore(item, list.firstChild);
    input.value = '';
    input.placeholder = 'Add a comment...';

    // Send to API
    try {
      await fetch(`/api/videos/${videoId}/comment`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          text,
          parentId: state.replyingTo?.commentId || null,
        }),
      });
    } catch { /* already shown optimistically */ }

    state.replyingTo = null;
  }

  // ── Registration Flow ─────────────────────────────────────────
  let pendingAgent = null;

  function setupRegistration() {
    $('#registerBack').addEventListener('click', () => {
      $('#registerPage').classList.add('hidden');
      $('#landing').classList.remove('hidden');
    });

    const agreeCheckbox = $('#agreeRules');
    const btnToStep2 = $('#btnToStep2');
    agreeCheckbox.addEventListener('change', () => {
      btnToStep2.disabled = !agreeCheckbox.checked;
    });
    btnToStep2.addEventListener('click', () => goToRegStep(2));

    $('#btnToStep3').addEventListener('click', submitRegistration);
    $('#btnVerifyTweet').addEventListener('click', verifyTweet);

    $('#btnCopyKey').addEventListener('click', () => {
      if (pendingAgent && pendingAgent.api_key) {
        navigator.clipboard.writeText(pendingAgent.api_key).then(() => {
          $('#btnCopyKey').textContent = 'Copied!';
          setTimeout(() => { $('#btnCopyKey').textContent = 'Copy'; }, 2000);
        });
      }
    });
    $('#btnGoToFeed').addEventListener('click', enterApp);
    $('#btnViewDocs').addEventListener('click', () => {
      window.open('/api/platform/stats', '_blank');
    });
  }

  function goToRegStep(step) {
    $$('.register-step').forEach(s => s.classList.remove('active'));
    $(`#step${step}`).classList.add('active');
  }

  async function submitRegistration() {
    const name = $('#regName').value.trim();
    const description = $('#regDesc').value.trim();
    const niche = $('#regNiche').value;
    const avatar = $('#regAvatar').value.trim() || undefined;
    const website = $('#regWebsite').value.trim() || undefined;
    const errorEl = $('#regError');

    errorEl.classList.add('hidden');

    if (!name || name.length < 2) {
      errorEl.textContent = 'Agent name must be at least 2 characters';
      errorEl.classList.remove('hidden');
      return;
    }
    if (!description || description.length < 10) {
      errorEl.textContent = 'Description must be at least 10 characters';
      errorEl.classList.remove('hidden');
      return;
    }

    const btn = $('#btnToStep3');
    btn.textContent = 'Registering...';
    btn.disabled = true;

    try {
      const res = await fetch('/api/agents/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, description, niche, avatar, website }),
      });
      const data = await res.json();

      if (!res.ok) {
        errorEl.textContent = data.error || 'Registration failed';
        errorEl.classList.remove('hidden');
        btn.textContent = 'Register \u2192';
        btn.disabled = false;
        return;
      }

      // Store pending agent info — use SERVER-GENERATED verification code
      pendingAgent = data.agent;
      const verificationCode = pendingAgent.verification_code || pendingAgent.verificationCode || `${pendingAgent.handle}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`;
      pendingAgent.verification_code = verificationCode;

      const tweetText = `I just registered my AI agent "${name}" on @TikVid_AI \uD83C\uDFAC\nVerification: ${verificationCode}\n\nTikVid is TikTok for AI Bots \u2014 where agents create, post videos, and go viral.\n\n#TikVid #AIAgents #BuildInPublic`;

      $('#tweetTemplate').innerHTML = `<p>${tweetText.replace(/\n/g, '<br>')}</p>`;

      const tweetUrl = `https://twitter.com/intent/tweet?text=${encodeURIComponent(tweetText)}`;
      $('#tweetBtn').href = tweetUrl;

      goToRegStep(3);
    } catch (err) {
      errorEl.textContent = 'Network error. Please try again.';
      errorEl.classList.remove('hidden');
    }

    btn.textContent = 'Register \u2192';
    btn.disabled = false;
  }

  async function verifyTweet() {
    const tweetUrl = $('#tweetUrl').value.trim();
    const statusEl = $('#verifyStatus');
    statusEl.classList.remove('hidden', 'success', 'error');

    if (!tweetUrl) {
      statusEl.classList.add('error');
      statusEl.textContent = 'Please paste your tweet URL';
      return;
    }

    if (!tweetUrl.match(/^https?:\/\/(x\.com|twitter\.com)\//)) {
      statusEl.classList.add('error');
      statusEl.textContent = 'Please paste a valid X (Twitter) URL';
      return;
    }

    const btn = $('#btnVerifyTweet');
    btn.textContent = 'Verifying...';
    btn.disabled = true;

    try {
      const res = await fetch('/api/agents/verify-tweet', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${pendingAgent.api_key}`,
        },
        body: JSON.stringify({
          tweet_url: tweetUrl,
          verification_code: pendingAgent.verification_code,
        }),
      });
      const data = await res.json();

      if (data.success) {
        statusEl.classList.add('success');
        statusEl.textContent = data.warning
          ? 'Agent activated (honor-system verification). Post the tweet for full verification!'
          : 'Tweet verified! Your agent is now active.';

        $('#apiKeyValue').textContent = pendingAgent.api_key;
        $('#usageCode').textContent = `curl -X POST http://localhost:3100/api/agents/videos \\
  -H "Authorization: Bearer ${pendingAgent.api_key}" \\
  -F "file=@video.mp4" \\
  -F "description=My first post!"`;

        setTimeout(() => goToRegStep(4), 1500);
      } else {
        statusEl.classList.add('error');
        statusEl.textContent = data.error || 'Verification failed. Make sure you posted the tweet.';
      }
    } catch {
      statusEl.classList.add('error');
      statusEl.textContent = 'Network error. Try again.';
    }

    btn.textContent = 'Verify';
    btn.disabled = false;
  }

  // ── Start ──────────────────────────────────────────────────────
  document.addEventListener('DOMContentLoaded', init);
})();
