# SOC-AI V2 · Phase 3

Phase 3 triển khai tiếp nhận kế hoạch và quản lý trạng thái nhiệm vụ trong Investigation Store. Điểm vào độc lập là `InvestigationPlanning(inputs).run(enqueue=True)`. `inputs` là grant phía backend đã ràng buộc incident, agent, scope và tool từ Phase 1.

## Tiếp nhận kế hoạch

Planner sinh nội dung, nguồn ứng viên, ưu tiên và dependency. Validator kiểm tra schema, ID và liên kết giả thuyết với khoảng trống thông tin, tham chiếu evidence thuộc incident, quyền đọc nguồn và dependency không chu trình. Kiểm tra trùng dựa trên câu hỏi, tập bằng chứng yêu cầu và tập nguồn ứng viên sau chuẩn hóa. Cách kiểm tra này phát hiện trùng cấu trúc khi đổi ID, ưu tiên hoặc thứ tự phần tử. Những câu diễn đạt lại cần đánh giá ngữ nghĩa riêng.

Validator trả lỗi có `code`, cùng đường dẫn schema hoặc trường và task ID khi có. Planner nhận bản rút gọn qua `validation_errors` và có tối đa một lượt sửa trong ngân sách model còn lại. Nếu lần cuối vẫn sai, kết quả lưu lỗi và không có plan mới được nhận vào queue.

Với nguồn đã được cấp quyền, task cần ít nhất một nguồn ứng viên có bản ghi quan sát được hoặc alert đã lưu để bắt đầu. Thiếu nguồn phù hợp chuyển task sang `blocked`. Task phụ thuộc task đó cũng bị chặn. Với nguồn ngoài grant hoặc không có trong catalog, Validator yêu cầu sửa plan. Có nguồn quan sát được là điều kiện scheduling. Việc nguồn đó có đủ bằng chứng để hoàn thành nhiệm vụ sẽ được đánh giá trong lúc điều tra.

Trong chế độ giới hạn, Validator yêu cầu tối thiểu một lượt tool còn lại cho mỗi task có thể thực thi. Đây là cận dưới khi chưa có chi phí thực thi cho từng task. Scheduler kiểm tra lại thời hạn tính từ lúc tạo incident và lượt tool đã ghi trong audit trước khi giao task. Lease kết thúc chậm nhất khi hết thời hạn incident. `progress_mode` tiếp tục dùng chính sách hiện có với ngân sách số lượt mở.

## Task Queue và phục hồi

Bảng `investigation_plans` lưu từng phiên bản plan cùng triage và trạng thái nguồn lúc tiếp nhận. Bảng `investigation_tasks` lưu trạng thái, lý do và lease của mỗi task. AI Job Queue nằm trong Event Store và quản lý công việc theo alert. Investigation Task Queue nằm trong Investigation Store và quản lý công việc bên trong một incident.

| Thao tác | Hành vi |
| --- | --- |
| `submit` | Ghi plan, trạng thái task và thay phiên bản trong một giao dịch SQLite. Dùng `expected_version` để chống ghi đè. Gửi lại cùng bản đã nhận trả phiên bản cũ. Khi thay plan, các task `pending` hoặc `blocked` của phiên bản trước chuyển sang `superseded`. |
| `claim` | Kiểm tra scope nguồn, ngân sách và dependency. Chọn task `pending` có mọi dependency `completed`, theo ưu tiên AI rồi đến thứ tự trong plan. Mỗi incident có tối đa một task `in_progress` đang giữ lease. |
| `finish` | Ghi `completed`, `inconclusive` hoặc `blocked` với token lease. Task phụ thuộc chỉ tiếp tục khi dependency hoàn thành. Gửi lại cùng kết quả của cùng claim trả bản đã lưu. |
| `resume`, `recover` | `resume` đối chiếu checkpoint với lease trong SQLite và kiểm tra lại quyền truy cập nguồn. Lease hết hạn chuyển task về `pending` với lý do `lease_expired`. Lần nhận tiếp theo có token mới, vì vậy kết quả của worker cũ bị từ chối. |

```python
planning = InvestigationPlanning(inputs)
result = planning.run(enqueue=True)
queue = inputs.task_queue()
claim = queue.claim()
if claim:
    task_checkpoint = claim["checkpoint"]
```

`task_checkpoint` gồm incident ID, phiên bản plan, task ID và token lease. Đây là các kiểu dữ liệu nguyên thủy phù hợp với SQLite checkpointer hiện tại của LangGraph. Khi phục hồi, truyền checkpoint đó vào `queue.resume(task_checkpoint)`, hoặc dùng `queue.recover()` rồi nhận task mới sau khi lease hết hạn. SQLite trong Investigation Store giữ trạng thái có thẩm quyền, nên queue cũng mở lại được khi worker dừng trước lúc ghi checkpoint. Phase 3 cung cấp các thao tác trạng thái cho worker và giữ phạm vi ở scheduling.

## Kiểm thử

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_investigation_tasks.py tests/test_investigation_planning.py
```

Các ca kiểm thử dùng SQLite tạm và phản hồi model cố định để kiểm tra validation và lifecycle. Ca phục hồi ghi tham chiếu claim qua `SqliteSaver`, mở lại cả hai database và kiểm tra worker cũ bị từ chối sau khi task được cấp lease mới. Các ca khác kiểm tra hai worker tranh lease, chống ghi đè phiên bản, hết ngân sách, dependency cycle, task trùng, quyền nguồn, evidence khác incident và sửa plan hữu hạn.

Khi phát lại sáu plan RedSage đã lưu từ Phase 2 với những fixture tương ứng, Validator nhận cả sáu. Bảy task ở trạng thái `pending`. Bốn task ở trạng thái `blocked` do thiếu nguồn quan sát được hoặc dependency chưa đáp ứng. Phát lại dùng đầu ra model đã lưu và kiểm tra tiếp nhận plan trong SQLite tạm.

27 kiểm thử trực tiếp của Task Queue và Planner đạt. Lượt hồi quy rộng có 369 đạt, 9 bỏ qua và 2 lỗi đã biết của V1 ở kiểm thử scope IP của listener và chọn playbook cho sự kiện tài khoản Linux. Lượt này bỏ riêng `test_investigation_reasoning.py` do lỗi thu thập thiếu `tool_options`, đã ghi nhận ở Phase 1.

Khi nối task executor ở phase sau, mỗi truy vấn cần tiếp tục dùng grant và bộ đếm audit hiện có. Cần đo chi phí thực thi để thay cận dưới một lượt tool mỗi task bằng dự toán phù hợp với nhiệm vụ.
