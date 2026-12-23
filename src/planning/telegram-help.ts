import { z } from 'zod';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import { ProductSchema } from '../contracts/scope.ts';

// Command catalog and role guides from V1 0072f72 (commands.js, roles.js and role-help.js).
export interface TelegramHelpProfile {
  id: string;
  name: string;
  department: string;
  description: string;
  kind: 'coordinator' | 'specialist' | 'reviewer' | 'release';
}

export const telegramPublicBot = z.strictObject({
  botId: TelegramAddressSchema.shape.botId,
  username: z.string().regex(/^[A-Za-z0-9_]{1,32}$/),
});
export const TelegramRoleCatalogSchema = z.strictObject({
  product: ProductSchema,
  roles: z.array(z.strictObject({
    id: z.string().regex(/^[a-z][a-z0-9-]{0,47}$/),
    kind: z.enum(['coordinator', 'specialist', 'reviewer', 'release']),
    bot: telegramPublicBot.optional(),
  })).max(32),
  agentManager: telegramPublicBot.optional(),
}).refine(({ roles, agentManager }) => {
  const bots = roles.flatMap(role => role.bot ? [role.bot] : []);
  if (agentManager) bots.push(agentManager);
  return new Set(roles.map(role => role.id)).size === roles.length
    && new Set(bots.map(bot => bot.botId)).size === bots.length
    && new Set(bots.map(bot => bot.username.toLowerCase())).size === bots.length;
}, 'telegram_role_catalog_conflict');
export type TelegramRoleCatalog = z.infer<typeof TelegramRoleCatalogSchema>;

export function renderTelegramTeam(roster: TelegramRoleCatalog) {
  const identity = (bot: z.infer<typeof telegramPublicBot>) => `@${bot.username} (bot ID ${bot.botId})`;
  return ['GoGo · Team', ...roster.roles.map(role => `${role.id}: ${role.bot ? identity(role.bot) : 'staffing pending'}`),
    ...(roster.agentManager ? [`AgentManager: ${identity(roster.agentManager)}`] : []),
  ].join('\n');
}

export const telegramCommandCatalog = [
  ['help', 'Chung', 'Xem hướng dẫn', '/help@Bot', 'read', 'KEEP'],
  ['commands', 'Chung', 'Liệt kê toàn bộ command theo vai trò', '/commands@Bot', 'read', 'KEEP'],
  ['team', 'Chung', 'Liệt kê bot đã cấu hình', '/team@Bot', 'read', 'KEEP'],
  ['skills', 'Chung', 'Xem role và kỹ năng của bot', '/skills@Bot', 'read', 'KEEP'],
  ['status', 'Công việc', 'Trạng thái task trong Topic', '/status@Bot', 'read', 'KEEP'],
  ['goal-new', 'Goal', 'Owner tạo goal từ issue trong kho mã tin cậy', '/goal-new@PMBot GoGo-BE#811', 'approval', 'KEEP'],
  ['goal-replan', 'Goal', 'Owner điều chỉnh kế hoạch và duyệt lại trước khi chạy', '/goal-replan@PMBot GOAL -- lý do', 'approval', 'KEEP'],
  ['goal-review', 'Goal', 'Owner review PR đúng phiên bản và duyệt merge qua goal', '/goal-review@PMBot GoGo-BE#907', 'approval', 'KEEP'],
  ['goal-reopen', 'Goal', 'Owner mở lại goal với Topic mới sau khi đã xoá', '/goal-reopen@PMBot GOAL', 'approval', 'KEEP'],
  ['goal-rebind', 'Goal', 'Owner gắn goal vào Topic hiện tại sau đối soát', '/goal-rebind@PMBot GOAL', 'approval', 'KEEP'],
  ['goal-list', 'Goal', 'Liệt kê goal và vị trí hàng chờ theo repo', '/goal-list@PMBot [key]', 'read', 'KEEP'],
  ['dashboard-init', 'Goal', 'Owner khởi tạo năm Dashboard theo từng bước có audit', '/dashboard-init@PMBot', 'approval', 'PENDING'],
  ['dashboard-bind', 'Goal', 'Owner đối soát Topic hoặc tin Dashboard đã tồn tại', '/dashboard-bind@PMBot KEY [MESSAGE_ID] --note ghi chú', 'approval', 'PENDING'],
  ['dashboard-repair', 'Goal', 'Owner xác nhận thao tác chưa xảy ra trước khi thử lại', '/dashboard-repair@PMBot KEY --absent --note ghi chú', 'approval', 'PENDING'],
  ['goal-status', 'Goal', 'Xem trạng thái goal trong Topic', '/goal-status@PMBot', 'read', 'KEEP'],
  ['goal-run', 'Goal', 'Owner bắt đầu một lượt chạy goal', '/goal-run@PMBot', 'approval', 'KEEP'],
  ['goal-retry', 'Goal', 'Owner thử lại node sau đối soát', '/goal-retry@PMBot NODE -- ghi chú', 'approval', 'KEEP'],
  ['goal-resolution', 'Goal', 'Owner quyết định fix/defer finding theo DoD', '/goal-resolution@PMBot NODE F-01 fix DIGEST -- lý do', 'approval', 'KEEP'],
  ['goal-debt', 'Goal', 'Owner đồng bộ finding đã duyệt defer sang Tech Debt', '/goal-debt@PMBot NODE', 'approval', 'KEEP'],
  ['goal-claude', 'Goal', 'Owner chuyển node thất bại cho Claude; --undo để thu hồi', '/goal-claude@PMBot NODE [--undo]', 'approval', 'PENDING'],
  ['goal-publish', 'Goal', 'Owner publish node đã kiểm chứng', '/goal-publish@PMBot NODE', 'approval', 'KEEP'],
  ['goal-close', 'Goal', 'Owner đóng goal; nhập ghi chú để đối soát quarantine', '/goal-close@PMBot [GOAL] -- ghi chú', 'approval', 'KEEP'],
  ['details', 'Công việc', 'Tra cứu chi tiết task đã tồn tại', '/details@Bot [be#123]', 'read', 'KEEP'],
  ['pending', 'GitHub', 'Danh sách issue OPEN của GoGo', '/pending@PMBot', 'read', 'KEEP'],
  ['pr-plan', 'GitHub', 'Liệt kê PR mở, CI, review và thứ tự merge', '/pr-plan@PMBot', 'read', 'KEEP'],
  ['pr-audit', 'GitHub', 'Owner gọi AI audit PR độc lập theo từng role', '/pr-audit@PMBot PLAN_ID owner/repo#123', 'approval', 'KEEP'],
  ['pr-audit-status', 'GitHub', 'Xem tiến độ AI audit PR', '/pr-audit-status@PMBot PLAN_ID owner/repo#123', 'read', 'KEEP'],
  ['pr-merge', 'GitHub', 'Owner duyệt merge PR đã được kiểm tra', '/pr-merge@PMBot PLAN_ID owner/repo#123', 'write', 'KEEP'],
  ['task', 'Công việc', 'Tạo Topic từ issue hoặc mô tả/AC', '/task@Bot be#123', 'write', 'PENDING'],
  ['pipeline', 'Quy trình', 'PM đề xuất BA → Dev → Review → QA', '/pipeline@PMBot', 'write', 'PENDING'],
  ['pipeline-status', 'Quy trình', 'Xem từng bước workflow', '/pipeline-status@PMBot', 'read', 'PENDING'],
  ['pipeline-approve', 'Quy trình', 'Owner duyệt workflow', '/pipeline-approve@PMBot', 'approval', 'PENDING'],
  ['staff', 'Nhân sự', 'Danh sách role trong task', '/staff@PMBot', 'read', 'KEEP'],
  ['request-role', 'Nhân sự', 'Đề xuất bổ sung bot chuyên trách', '/request-role@PMBot qa-engineer -- lý do', 'write', 'KEEP'],
  ['approve-role', 'Nhân sự', 'Owner duyệt bổ sung role', '/approve-role@PMBot qa-engineer', 'approval', 'KEEP'],
  ['deny-role', 'Nhân sự', 'Owner từ chối bổ sung role', '/deny-role@PMBot qa-engineer', 'approval', 'KEEP'],
  ['assign', 'Thực thi', 'Owner phân công bot cho task', '/assign@DevBot', 'approval', 'PENDING'],
  ['approve', 'Thực thi', 'Owner cho phép agent thực thi code', '/approve@DevBot', 'approval', 'PENDING'],
  ['run', 'Thực thi', 'Alias có kiểm soát của approve', '/run@DevBot', 'approval', 'PENDING'],
  ['cancel', 'Thực thi', 'Owner hủy task/agent', '/cancel@DevBot', 'approval', 'MERGE'],
  ['handoff', 'Bàn giao', 'Bàn giao task có @mention đúng role', '/handoff@Bot qa-engineer -- bằng chứng', 'write', 'KEEP'],
  ['accept', 'Bàn giao', 'Xác nhận nhận task', '/accept@Bot', 'write', 'KEEP'],
  ['review', 'Chất lượng', 'Yêu cầu reviewer đọc code đã xác minh', '/review@ReviewBot', 'read', 'KEEP'],
  ['publish', 'GitHub', 'Owner tạo PR sau verification', '/publish@ReleaseBot', 'approval', 'PENDING'],
  ['release-bind', 'Release', 'Owner liên kết Topic Release hiện tại', '/release-bind@ReleaseBot', 'approval', 'KEEP'],
  ['release-check', 'Release', 'Owner quét build artifacts mới ngay', '/release-check@ReleaseBot', 'read', 'KEEP'],
  ['release-status', 'Release', 'Xem trạng thái báo build', '/release-status@ReleaseBot', 'read', 'KEEP'],
  ['finish', 'Nghiệm thu', 'Owner xác nhận task COMPLETED', '/finish@PMBot', 'approval', 'KEEP'],
  ['sprint-start', 'Sprint', 'Owner mở sprint', '/sprint-start@PMBot 2026-W46', 'approval', 'KEEP'],
  ['sprint-close', 'Sprint', 'Owner đóng sprint và tạo retro', '/sprint-close@PMBot 2026-W46', 'approval', 'KEEP'],
  ['retro', 'Sprint', 'Xem báo cáo retro', '/retro@PMBot 2026-W46', 'read', 'KEEP'],
  ['retro-propose', 'Sprint', 'Đề xuất cải tiến skill/rule', '/retro-propose@PMBot 2026-W46 workflow -- thay đổi | bằng chứng', 'write', 'KEEP'],
  ['retro-approve', 'Sprint', 'Owner duyệt retro proposal', '/retro-approve@PMBot 2026-W46 P-xxxx', 'approval', 'KEEP'],
  ['retro-reject', 'Sprint', 'Owner từ chối retro proposal', '/retro-reject@PMBot 2026-W46 P-xxxx', 'approval', 'KEEP'],
  ['retro-complete', 'Sprint', 'Owner chốt retro không có thay đổi', '/retro-complete@PMBot 2026-W46', 'approval', 'KEEP']
] as const;

const roleActions: Record<TelegramHelpProfile['kind'], readonly string[]> = {
  coordinator: [
    'commands', 'task-details', 'pr-plan', 'pr-audit', 'pr-audit-status', 'pr-merge', 'pending-tasks', 'pipeline',
    'pipeline-approve', 'pipeline-status', 'task', 'status', 'skills', 'team', 'staff', 'request-role',
    'approve-role', 'deny-role', 'sprint-start', 'sprint-close', 'retro', 'retro-propose', 'retro-approve', 'retro-reject',
    'retro-complete', 'finish', 'handoff', 'accept', 'help',
  ],
  specialist: [
    'commands', 'task-details', 'task', 'status', 'skills', 'team', 'approve', 'run',
    'assign', 'cancel', 'handoff', 'accept', 'help',
  ],
  reviewer: [
    'commands', 'task-details', 'status', 'skills', 'team', 'review', 'handoff', 'accept',
    'help',
  ],
  release: [
    'commands', 'task-details', 'status', 'skills', 'team', 'publish', 'release-bind', 'release-check',
    'release-status', 'handoff', 'accept', 'help',
  ],
};

const roleGuide: ReadonlyMap<string, readonly [string, string, string]> = new Map(Object.entries({
  'project-manager': ['Điều phối công việc, phân vai, quản lý sprint, retrospective và PR của GoGo.', 'kiểm tra các PR tồn đọng', 'task đang đến đâu?'],
  'product-owner': ['Xác định ưu tiên sản phẩm và tiêu chí chấp nhận.', 'tiêu chí nghiệm thu của task này là gì?', 'cần ưu tiên yêu cầu nào?'],
  'product-manager': ['Quản lý roadmap, phạm vi và giá trị sản phẩm.', 'giải thích mục tiêu tính năng này', 'có yêu cầu nào chưa rõ?'],
  'delivery-manager': ['Theo dõi tiến độ bàn giao, phụ thuộc và rủi ro vận hành.', 'tổng hợp tình trạng bàn giao', 'task nào đang bị chặn?'],
  'business-analyst': ['Phân tích nghiệp vụ, luồng người dùng, acceptance criteria và câu hỏi cần Owner quyết định.', 'yêu cầu nghiệp vụ của task này là gì?', 'điều kiện nghiệm thu cụ thể thế nào?'],
  'ux-researcher': ['Nghiên cứu trải nghiệm, giả thuyết và bằng chứng người dùng.', 'tóm tắt vấn đề trải nghiệm của task', 'cần kiểm chứng điều gì?'],
  'product-designer': ['Thiết kế giao diện và bàn giao thiết kế theo yêu cầu được duyệt.', 'đã bàn giao thiết kế những gì?', 'còn thiếu trạng thái UI nào?'],
  'solution-architect': ['Thiết kế giải pháp, hợp đồng API, tích hợp và rủi ro kiến trúc.', 'đánh giá giải pháp kỹ thuật', 'phụ thuộc API nào?'],
  'tech-lead': ['Điều phối kỹ thuật, định hướng triển khai và chất lượng code.', 'đánh giá rủi ro kỹ thuật', 'cần Dev nào xử lý?'],
  'backend-engineer': ['Triển khai Backend, API, kiểm tra hợp đồng và lỗi dịch vụ.', 'đã code những gì và chạy test nào?', 'có blocker nào không?'],
  'frontend-engineer': ['Triển khai Web/CMS và các tích hợp API trên giao diện.', 'đã sửa màn hình nào?', 'kiểm thử frontend thế nào?'],
  'ui-engineer': ['Hiện thực UI, component và kiểm tra độ khớp thiết kế.', 'đã hoàn thành component nào?', 'còn sai khác thiết kế gì?'],
  'mobile-engineer': ['Triển khai iOS/Android, UI Mobile và tích hợp API.', 'đã sửa phần nào trên Mobile?', 'build có đạt không?'],
  'database-engineer': ['Quản lý schema, migration, an toàn dữ liệu và hiệu năng truy vấn.', 'migration có rủi ro gì?', 'đã kiểm tra DB thế nào?'],
  'data-engineer': ['Xây dựng pipeline dữ liệu, chất lượng và các bản import.', 'đã kiểm tra dữ liệu đầu vào chưa?', 'còn vấn đề data quality nào?'],
  'ai-engineer': ['Thiết kế tích hợp AI, prompts, đánh giá và ngân sách inference.', 'AI đang dùng model nào?', 'đã có benchmark chưa?'],
  'devops-engineer': ['CI/CD, hạ tầng, cấu hình triển khai và bảo mật runtime.', 'pipeline deploy đang ở bước nào?', 'có lỗi infrastructure không?'],
  'sre-engineer': ['Độ tin cậy, quan sát hệ thống, sự cố và khả năng phục hồi.', 'có incident nào ảnh hưởng task?', 'SLO đã được kiểm tra chưa?'],
  'security-engineer': ['Kiểm tra bảo mật, quyền truy cập, secret và lỗ hổng.', 'có rủi ro bảo mật nào?', 'những quyền nào cần giới hạn?'],
  'qa-engineer': ['Thiết kế và chạy kiểm thử QA, xác minh acceptance criteria và regression.', 'đã test những gì, pass hay fail?', 'còn lỗi nào chặn nghiệm thu?'],
  'test-automation-engineer': ['Automation tests, regression suites và độ phủ kiểm thử.', 'đã thêm test tự động chưa?', 'suite nào chưa đạt?'],
  'code-reviewer': ['Review độc lập: logic, an toàn, API compatibility và chất lượng code.', 'review kết luận thế nào?', 'có finding nào cần sửa?'],
  'technical-writer': ['Tài liệu kỹ thuật, hướng dẫn sử dụng và tính nhất quán của tài liệu.', 'tài liệu nào đã cập nhật?', 'chỗ nào chưa mô tả rõ?'],
  'release-manager': ['Chuẩn bị PR, checklist phát hành và đánh giá release readiness.', 'PR đã sẵn sàng chưa?', 'còn điều kiện release nào chưa đạt?'],
  'support-engineer': ['Tiếp nhận vấn đề, tái hiện lỗi và hỗ trợ vận hành.', 'đã xác minh lỗi người dùng chưa?', 'cần thông tin gì để hỗ trợ?']
}));

const maxLength = 3450;

export function canRoleHandle(profile: Pick<TelegramHelpProfile, 'kind'>, name: string): boolean {
  const action = name === 'pending' ? 'pending-tasks' : name === 'details' ? 'task-details' : name;
  return Object.hasOwn(roleActions, profile.kind) && roleActions[profile.kind].includes(action);
}

function cleanUsername(username: string): string {
  return (username || 'Bot').replace(/[^A-Za-z0-9_]/g, '');
}

function commandExample(example: string, username: string): string {
  // Telegram Privacy Mode requires the slash-first form for Release topic commands.
  if (/^\/release-(?:bind|status|check)@/i.test(example)) {
    return example.replace('@ReleaseBot', '@' + username);
  }
  return example.replace(/^\/([a-z][a-z0-9-]*)@(?:PMBot|DevBot|ReviewBot|ReleaseBot|Bot)(?=\s|$)/i,
    (_match, command: string) => '@' + username + ' /' + command);
}

function formatCommandCatalog(username: string, profile: TelegramHelpProfile, includeGoalCommands: boolean): string {
  const name = cleanUsername(username);
  const bot = '@' + name;
  const lines = ['📚 Các lệnh GoGo-Agentic được phép dùng với ' + bot,
    'Chỉ xử lý @Bot /command hoặc @Bot câu hỏi. Lệnh thay đổi trạng thái vẫn kiểm tra ACL/approval.', ''];
  const icons = { approval: '🔐 ', write: '✏️ ', read: '🔎 ' };
  let currentGroup = '';
  for (const [command, group, description, example, kind] of telegramCommandCatalog) {
    const goalCommand = command.startsWith('goal-') || command.startsWith('dashboard-');
    if (!canRoleHandle(profile, command) && !(includeGoalCommands && goalCommand)) continue;
    if (group !== currentGroup) {
      lines.push('▸ ' + group);
      currentGroup = group;
    }
    lines.push(icons[kind] + commandExample(example, name) + ' — ' + description);
  }

  const output: string[] = [];
  let length = 0;
  for (const line of lines) {
    if (length + line.length > maxLength) {
      output.push('… Nhắn ' + bot + ' /help để xem hướng dẫn bổ sung.');
      break;
    }
    output.push(line);
    length += line.length + 1;
  }
  return output.join('\n');
}

function escapeHtml(value: string): string {
  return value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');
}

function roleHelpText(username: string, profile: TelegramHelpProfile): string {
  const [responsibility, ...questions] = roleGuide.get(profile.id) ??
    [profile.description || 'Làm việc theo role đã cấu hình.', 'task đang đến đâu?', 'đang bị chặn ở đâu?'];
  const bot = '@' + escapeHtml(username);
  const example = (command: string) => '<code>' + bot + ' /' + command + '</code>';
  const lines = [
    '<b>🤖 GoGo-Agentic · Hướng dẫn ' + escapeHtml(profile.name || 'Bot') + '</b>',
    'Bot: <code>' + bot + '</code>',
    'Bộ phận: ' + escapeHtml(profile.department || 'Chưa cấu hình'),
    'Chuyên môn: ' + escapeHtml(responsibility),
    '',
    '<b>✅ Cách gọi bot</b>',
    '1. Gõ <code>@</code> và chọn bot từ gợi ý Telegram.',
    '2. Sau dấu cách, nhập lệnh hoặc câu hỏi.',
    example('help') + ' — mở hướng dẫn chính bot này.',
    example('commands') + ' — tất cả lệnh bot được phép dùng.',
    '',
    '<b>💬 Hỏi bằng tiếng Việt</b>',
    ...questions.map(question => '<code>' + bot + ' ' + escapeHtml(question) + '</code>'),
    '',
    '<b>📋 Công việc và lệnh</b>',
  ];

  const shortlist = telegramCommandCatalog.filter(([command]) => command !== 'help' && command !== 'commands' && canRoleHandle(profile, command))
    .slice(0, 13);
  const name = cleanUsername(username);
  for (const [, , description, sample] of shortlist) {
    lines.push('<code>' + escapeHtml(commandExample(sample, name)) + '</code> — ' + escapeHtml(description));
  }

  if (profile.kind === 'coordinator') {
    lines.push('', '<b>🔁 Sprint &amp; cải tiến</b>',
      'PM lập workflow, điều phối role và retrospective; owner duyệt các checkpoint ghi dữ liệu.');
  } else if (profile.id === 'qa-engineer') {
    lines.push('', 'QA chỉ thực thi các kiểm tra đã cấu hình sau khi workflow tới bước TEST.');
  } else if (profile.id === 'business-analyst') {
    lines.push('', 'BA được hỏi Owner qua nút chọn hoặc ô Reply nếu thiếu quyết định nghiệp vụ.');
  } else if (profile.id === 'code-reviewer') {
    lines.push('', 'Code Review không tự merge; chỉ kết luận khi có bằng chứng.');
  }
  lines.push('', '<b>🔐 Quyền hạn</b>',
    'Xem thông tin chỉ đọc: thành viên đã được cấp ACL.',
    'Chạy code, duyệt, merge, publish và thay đổi policy: vẫn theo quyền Owner.',
    'Chỉ trả lời khi được @mention đích danh. Không tự kích hoạt bot khác ngoài workflow đã duyệt.');

  let output = '';
  for (const line of lines) {
    if (output.length + line.length + 1 > maxLength) {
      output += '<i>… Dùng ' + example('commands') + ' để xem đủ lệnh.</i>\n';
      break;
    }
    output += line + '\n';
  }
  return output.trim();
}

export function renderTelegramHelp(command: 'help' | 'commands', username: string, profile: TelegramHelpProfile,
  includeGoalCommands: boolean) {
  if (command === 'commands') return { text: formatCommandCatalog(username, profile, includeGoalCommands) };
  return {
    text: roleHelpText(username, profile),
    parse_mode: 'HTML' as const,
    reply_markup: { inline_keyboard: [
      [{ text: '🧑‍💻 Vai trò', callback_data: 'gogo:help:0' }, { text: '💬 Ví dụ hỏi', callback_data: 'gogo:help:1' }],
      [{ text: '🔐 Owner duyệt', callback_data: 'gogo:help:2' }, { text: '📋 Commands', callback_data: 'gogo:help:3' }],
      [{ text: '🛠️ Xử lý lỗi', callback_data: 'gogo:help:4' }],
    ] },
  };
}
