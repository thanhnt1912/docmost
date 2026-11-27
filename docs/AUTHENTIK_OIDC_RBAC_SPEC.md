# Chuẩn Phân Quyền Authentik OIDC (RBAC Specification)

> **Mục tiêu**: Định nghĩa chuẩn phân quyền dựa trên Role & Group từ hệ thống Authentik OIDC (`sso.ngtrac.io.vn`), áp dụng cho **SME AI Assistant** (`saas.ngtrac.io.vn`, `admin-saas.ngtrac.io.vn`) và có thể tái sử dụng thống nhất cho các dịch vụ khác trong cùng hệ sinh thái (như `profile-service`, v.v.).

---

## 1. Tổng Quan Kiến Trúc (Architecture Overview)

Hệ thống sử dụng **Authentik** làm **Identity Provider (IdP)** trung tâm. Mọi dịch vụ vệ tinh (**Service Providers - SP**) ủy thác việc xác thực danh tính cho Authentik thông qua giao thức **OpenID Connect (OIDC)** Authorization Code Flow.

```mermaid
flowchart TD
    User([Người dùng / Nhân viên]) -->|Truy cập| FE[Frontend / Portal / Admin]
    FE -->|Redirect Login| SSO[Authentik SSO\nsso.ngtrac.io.vn]
    SSO -->|Nhập thông tin & Xác thực| SSO
    SSO -->|Trả về Auth Code| FE
    FE -->|Exchange Code / SSO Callback| BE[Backend API Gateway]
    BE -->|Exchange Code + Secret| SSO
    SSO -->|Token + UserInfo + Claims: role, groups| BE
    BE -->|Kiểm tra Rule RBAC| RBAC{RBAC Evaluator}
    RBAC -->|role=admin| FULL[Toàn quyền mọi Portal & Service]
    RBAC -->|role=user + group:user| PORTAL[Quyền truy cập Portal: saas]
    RBAC -->|role=user + group:staff| ADMIN[Quyền truy cập Admin: admin-saas]
    RBAC -->|role=user + group:super-admin| SVC_ADMIN[Admin trong Service chỉ định]
    BE -->|Cấp App Session JWT| FE
```

---

## 2. Cấu Trúc Payload Claims Từ Authentik OIDC

Khi Backend hoặc Client gọi tới endpoint `https://sso.ngtrac.io.vn/application/o/userinfo/` (hoặc giải mã `id_token`), payload JSON chuẩn chứa các trường sau:

### Mẫu UserInfo Payload
```json
{
  "sub": "b2c12345-6789-4abc-def0-123456789abc",
  "email": "thanhnt@company.com",
  "email_verified": true,
  "name": "Nguyễn Trọng Thành",
  "preferred_username": "thanhnt",
  "role": "user",
  "groups": [
    {
      "pk": "5db3824c-2f7c-49eb-a043-db4f32c4970c",
      "name": "staff",
      "isSuperuser": false,
      "memberCount": 0
    },
    {
      "pk": "4ea1309b-1783-4ba6-a65f-cff68e914b77",
      "name": "user",
      "isSuperuser": false,
      "memberCount": 0
    }
  ]
}
```

> **Lưu ý tính tương thích**:
> Nhiều IdP hoặc cấu hình Authentik mapping khác có thể trả `groups` dưới dạng danh sách chuỗi: `["user", "staff"]`. 
> Bộ phân tích quyền (RBAC Evaluator) ở tầng Service **phải parse linh hoạt cả 2 định dạng**:
> 1. Danh sách Object: `[{"name": "...", "isSuperuser": bool}]`
> 2. Danh sách String: `["staff", "user", "super admin group"]`

---

## 3. Ma Trận Phân Quyền (RBAC Access Matrix)

| Vai trò OIDC (`role`) | Nhóm OIDC (`groups`) | Portal Doanh nghiệp (`saas`) | Admin Hệ thống (`admin-saas`) | Quyền hạn trong Backend API |
| :--- | :--- | :---: | :---: | :--- |
| **`admin`** | *Bất kỳ / Không phụ thuộc group* | **CHO PHÉP** | **CHO PHÉP** | **SYSTEM_SUPER_ADMIN**:<br>- Toàn quyền truy cập mọi API.<br>- Cấu hình hệ thống, quản trị key pool, xem audit log, quản trị mọi shop. |
| **`user`** | Chứa `super admin group` *(hoặc group có `isSuperuser: true`)* | **CHO PHÉP** | **CHO PHÉP** | **SERVICE_SUPER_ADMIN**:<br>- Có quyền quản trị tương đương `admin` trong phạm vi service được gán.<br>- Quản lý cấu hình, người dùng và dữ liệu của service. |
| **`user`** | Chứa `staff` (không có `user`) | **TỪ CHỐI** | **CHO PHÉP** | **STAFF_OPERATOR**:<br>- Vận hành quản trị hệ thống: Quản lý shop, duyệt forum, xem thống kê import.<br>- Bị giới hạn các tính năng nhạy cảm cấp root (như xóa vĩnh viễn cấu hình hệ thống). |
| **`user`** | Chứa `user` (không có `staff`) | **CHO PHÉP** | **TỪ CHỐI** | **MERCHANT_USER**:<br>- Quản lý Shop cá nhân/được phân công (sản phẩm, đơn hàng, AI advisor).<br>- Không thể đăng nhập hoặc gọi API quản trị hệ thống (`/sys-admin/*`). |
| **`user`** | Chứa cả `user` **VÀ** `staff` | **CHO PHÉP** | **CHO PHÉP** | **HYBRID_USER**:<br>- Đăng nhập được cả 2 portal.<br>- Ở mỗi portal sẽ hành xử theo đúng quyền của phân hệ đó. |
| **`user`** | Không có group nào hợp lệ | **TỪ CHỐI** | **TỪ CHỐI** | **NO_ACCESS**: Báo lỗi `403 Forbidden` - Tài khoản chưa được gán nhóm phân quyền. |

---

## 4. Chuẩn Hóa Logic Đánh Giá Quyền (Standard RBAC Logic)

Dưới đây là thuật toán cốt lõi có thể dùng chung cho mọi ngôn ngữ (Go, Node.js, Python, Vue/React):

```typescript
interface AuthentikGroup {
  pk?: string;
  name: string;
  isSuperuser?: boolean;
}

interface AuthentikUserClaim {
  role?: string;
  groups?: (string | AuthentikGroup)[];
}

export function evaluatePermissions(claims: AuthentikUserClaim) {
  const role = (claims.role || '').toLowerCase().trim();
  
  // Chuẩn hóa danh sách group names và cờ isSuperuser
  const groupNames: string[] = [];
  let hasSuperuserGroup = false;

  if (Array.isArray(claims.groups)) {
    for (const g of claims.groups) {
      if (typeof g === 'string') {
        const name = g.toLowerCase().trim();
        groupNames.push(name);
        if (name === 'super admin group' || name === 'superadmin' || name === 'super-admin') {
          hasSuperuserGroup = true;
        }
      } else if (g && typeof g === 'object') {
        const name = (g.name || '').toLowerCase().trim();
        groupNames.push(name);
        if (g.isSuperuser || name === 'super admin group' || name === 'superadmin') {
          hasSuperuserGroup = true;
        }
      }
    }
  }

  // 1. Nếu role = "admin" -> Toàn quyền hệ thống
  if (role === 'admin') {
    return {
      canAccessPortal: true,
      canAccessAdmin: true,
      isSystemAdmin: true,
      assignedRole: 'SYSTEM_SUPER_ADMIN'
    };
  }

  // 2. Nếu role = "user" nhưng thuộc "super admin group"
  if (hasSuperuserGroup) {
    return {
      canAccessPortal: true,
      canAccessAdmin: true,
      isSystemAdmin: true,
      assignedRole: 'SERVICE_SUPER_ADMIN'
    };
  }

  // 3. Nếu role = "user", kiểm tra từng group cụ thể
  const hasUserGroup = groupNames.includes('user');
  const hasStaffGroup = groupNames.includes('staff');

  return {
    canAccessPortal: hasUserGroup,
    canAccessAdmin: hasStaffGroup,
    isSystemAdmin: false,
    assignedRole: hasStaffGroup && hasUserGroup 
      ? 'HYBRID_STAFF_USER' 
      : hasStaffGroup 
        ? 'SYSTEM_STAFF' 
        : hasUserGroup 
          ? 'MERCHANT_USER' 
          : 'NO_ACCESS'
  };
}
```

---

## 5. Kế Hoạch Triển Khai Cho SME AI Assistant

### Phase 1: Cấu hình biến môi trường (`.env`)
Bổ sung các tham số OIDC vào file cấu hình:
```env
OIDC_ENABLED=true
OIDC_ISSUER=https://sso.ngtrac.io.vn/application/o/private-service/
OIDC_CLIENT_ID=<YOUR_OIDC_CLIENT_ID>
OIDC_CLIENT_SECRET=<YOUR_OIDC_CLIENT_SECRET>
OIDC_AUTHORIZE_URL=https://sso.ngtrac.io.vn/application/o/authorize/
OIDC_TOKEN_URL=https://sso.ngtrac.io.vn/application/o/token/
OIDC_USERINFO_URL=https://sso.ngtrac.io.vn/application/o/userinfo/
OIDC_REDIRECT_URI=https://api-saas.ngtrac.io.vn/api/v1/auth/sso/callback
```

### Phase 2: Backend (Go)
1. **Database Migration**:
   - Thêm cột `sso_provider VARCHAR(50)`, `sso_id VARCHAR(100)`, `groups TEXT[]` vào bảng `users`.
   - Đảm bảo trường hợp user SSO đăng nhập lần đầu sẽ tự động tạo tài khoản (JIT Provisioning) và gán mặc định vào một Shop ban đầu (hoặc tạo shop mới).
2. **Endpoints mới**:
   - `GET /api/v1/auth/sso/login`: Redirect trình duyệt tới Authentik Authorize URL với state ngẫu nhiên (CSRF protection).
   - `GET /api/v1/auth/sso/callback`: Nhận `code` và `state`, gọi Authentik Token URL để lấy token, gọi UserInfo URL lấy Profile/Groups/Role.
   - Phân tích quyền theo chuẩn mục 4:
     - Nếu user chỉ có quyền Admin mà cố truy cập Portal: Báo lỗi hoặc điều hướng sang trang tương ứng.
     - Sinh JWT session của ứng dụng có chứa claim quyền phù hợp.
3. **Cập nhật Middleware (`auth_middleware.go`)**:
   - `SystemAdminMiddleware`: Chấp nhận cả `SYSTEM_SUPER_ADMIN`, `SERVICE_SUPER_ADMIN` và `SYSTEM_STAFF` (cho các route xem báo cáo/quản lý shop cấp hệ thống).

### Phase 3: Frontend Portal (`saas.ngtrac.io.vn`)
1. **Trang Login (`Login.vue`)**:
   - Thêm nút **"Đăng nhập bằng SSO / Authentik"** với icon chìa khóa/hệ thống chuyên nghiệp.
   - Khi bấm, chuyển hướng tới endpoint `/api/v1/auth/sso/login` hoặc gọi OIDC Authorize URL.
2. **Xử lý đăng nhập thành công**:
   - Nhận App Token, lưu vào store, kiểm tra quyền `canAccessPortal`. Nếu tài khoản chỉ có quyền `staff`, thông báo hướng dẫn người dùng đăng nhập qua cổng Admin.

### Phase 4: Admin Portal (`admin-saas.ngtrac.io.vn`)
1. **Trang Login**:
   - Thêm nút **"Đăng nhập SSO Quản trị viên"**.
2. **Route Guard**:
   - Kiểm tra `canAccessAdmin` hoặc vai trò `admin`, `staff`, `super admin group`. Chặn các tài khoản chỉ có role `user` đơn thuần.

---

## 6. Hướng Dẫn Tái Sử Dụng Cho Các Dịch Vụ Khác (Other Services)

Khi bạn triển khai dịch vụ mới (ví dụ: `profile-service`, `crm-service`, `analytics-service`):

1. **Trên Authentik**:
   - Tạo Provider OIDC mới (hoặc dùng chung Provider `private-service` nếu là multi-service scope).
   - Đảm bảo Property Mapping đã gán Scope `openid profile email` và map thêm attribute `groups` và `role`.
   - Thêm Callback URL của dịch vụ mới vào danh sách **Redirect URIs/Regexes**.
2. **Trong source code của dịch vụ mới**:
   - Sao chép logic `evaluatePermissions` tại mục 4 vào middleware xác thực của dịch vụ.
   - Kiểm tra xem dịch vụ đó là loại dịch vụ dành cho người dùng cuối (Portal) hay nhân viên vận hành (Backoffice/Admin), từ đó áp dụng filter `canAccessPortal` hay `canAccessAdmin`.
