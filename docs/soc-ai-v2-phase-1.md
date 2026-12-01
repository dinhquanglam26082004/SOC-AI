# SOC-AI V2 · Phase 1

Phase 1 đã có giao diện Python nội bộ để chuẩn bị dữ liệu cho Planner và Investigator. Điểm vào là `agents.investigation_inputs.InvestigationInputs`. Worker, API và LangGraph đang chạy vẫn dùng V1. Phase này không gọi Ollama và không cần migration.

## Luồng dữ liệu và quyền

Backend cấp quyền đọc hồ sơ theo `incident_id` và `agent_id`, cùng một allowlist công cụ. Backend phải xác thực người gọi trước khi cấp ba giá trị này. Dịch vụ tra quan hệ incident → alert trong Investigation Store, đọc bản ghi tương ứng từ Event Store, đối chiếu ID và agent rồi dùng cửa sổ sự kiện ±15 phút của `LocalTools`. Một grant cho phép đọc evidence đã lưu của incident đó. Allowlist chi phối việc khám phá năng lực và gọi truy xuất tri thức mới. Mọi tham chiếu evidence truyền vào đều được tra lại trong chính incident.

```python
from agents.investigation_inputs import InvestigationInputs

# Các giá trị grant do backend cung cấp sau khi kiểm tra quyền.
inputs = InvestigationInputs(event_store, investigation_store,
                            incident_id=incident_id, agent_id=agent_id,
                            allowed_tools=allowed_tools)
incident = inputs.incident_context()
catalog = inputs.catalog()
registry = inputs.registry()
planner_json = inputs.model_context("planner", source_name="auth")
```

| Thành phần | Dữ liệu và giới hạn |
| --- | --- |
| Incident Context | Raw alert đã lưu, ID nguồn, timestamp, rule, thực thể, nguồn log, scope, giới hạn và ngân sách lượt gọi còn lại. Trường thiếu trong dữ liệu cũ giữ trạng thái thiếu. |
| Data Catalog | Đọc SQLite ở chế độ `mode=ro` bằng câu SQL cố định, có timeout, ràng buộc agent và thời gian sự kiện. Liệt kê kênh tiếp nhận Wazuh/Zeek, họ dữ liệu, trường có thể có, giới hạn quan sát và khoảng thời gian thấy trong mẫu. Các họ có thể chồng lấn, chẳng hạn một bản ghi thuộc cả Wazuh và xác thực. |
| Tool Registry | Mô tả năng lực, nguồn, giới hạn của 17 công cụ hiện có và `search_knowledge`. Schema tham số lấy từ chính Pydantic model. Caller chỉ thấy các mục được cấp. Các giới hạn riêng của bộ thực thi V1, ví dụ điều kiện đối với flow aggregate và rootkit, được ghi trong metadata. |
| Knowledge Retrieval | `search_knowledge` nhận câu hỏi và một trong ba giá trị `mitre`, `cve`, `playbooks`. Cả tìm theo ID và tìm theo embedding đều giới hạn theo kho. Kết quả có document ID, nguồn, chunk, trích đoạn và guidance ID. Investigation Store lưu chúng dưới loại `guidance` và ghi audit lượt gọi. |

Data Catalog xem tối đa 256 bản ghi mới nhất trong scope và đọc thêm một hàng để phát hiện mẫu bị cắt. `observed` nghĩa là có bản ghi tương ứng trong mẫu. `not_observed` nghĩa là đã đọc hết cửa sổ và không thấy bản ghi phù hợp. Với mẫu bị cắt, nguồn chưa thấy nhận `unknown`. Lỗi truy cập chỉ mục cho kết quả `unavailable`. Các mốc `first_observed` và `last_observed` thuộc mẫu. `retention_days` là `null` vì Event Store chưa cung cấp thời hạn lưu trữ thực tế theo nguồn.

## Context cho model local

Planner nhận dữ kiện, danh mục nguồn theo trạng thái và tên công cụ được cấp. Có thể yêu cầu mô tả một năng lực qua `tool_name` hoặc chi tiết một nguồn qua `source_name`. Investigator có thể yêu cầu schema rút gọn của một công cụ. Hai vai trò nhận được danh sách evidence và guidance riêng. Phần raw đầy đủ chỉ nằm ở giao diện backend.

```python
references = inputs.search_knowledge({"question": question, "corpus": "mitre", "top_k": 2})
if references["status"] == "ok":
    refs = [item["guidance_id"] for item in references["items"]]
    packet = inputs.model_context("investigator", tool_name=selected_tool,
                                  evidence_ids=refs, reserved_tokens=message_reserve)
```

`model_context()` trả chuỗi JSON hoàn chỉnh. Kích thước UTF-8 được chặn bởi giá trị nhỏ hơn giữa `context_chars` và `OLLAMA_NUM_CTX − OLLAMA_NUM_PREDICT − reserved_tokens`. Với cấu hình 4096/1024 và phần dành cho message mặc định 256, packet tối đa 2816 byte. Đây là cách ước lượng bảo thủ cho tokenizer của model local. Khi tích hợp, caller phải tính `reserved_tokens` cho system prompt, lịch sử và schema nằm ngoài packet, sử dụng packet như dữ liệu không đáng tin cậy. Metadata bắt buộc vượt ngân sách sẽ báo lỗi. Nội dung tùy chọn bị lược được đánh dấu `truncated`.

Mỗi lượt đọc tối đa 12 evidence theo ID được chọn hoặc lấy một trang gần nhất khi thiếu ID. Một lần tìm RAG nhận tối đa 600 ký tự câu hỏi và ba trích đoạn. Timeout, giới hạn một truy xuất V2 đang chạy trong mỗi process và ngân sách tool lấy từ Investigation Store giúp hạn chế tài nguyên. Một nguồn RAG lỗi hoặc đang bận trả `unavailable`. Một truy vấn thành công với kết quả rỗng trả `empty`.

## Kiểm thử và trạng thái

Lệnh sau chạy ca kiểm thử tích hợp trên bản sao của SQLite và Chroma hiện có, cùng các ca kiểm thử scope, phân quyền, nguồn thiếu, guidance và ngân sách. Cần có embedding model trong cache. Bộ kiểm thử dùng hồ sơ audit tạm. Có thể đặt `SOC_TEST_EVENT_SNAPSHOT` để chọn snapshot SQLite khác.

```powershell
$env:SOC_TEST_LOCAL_FOUNDATION = '1'
.\.venv\Scripts\python.exe -m pytest -q tests/test_investigation_inputs.py tests/test_investigation_context.py tests/test_investigation_source_tools.py
```

Kết quả trên workspace này là **29 passed**. Trên bản sao dữ liệu hiện có, raw alert khớp với bản lưu, catalog đọc được hai bản ghi trong cửa sổ đã chọn. Tìm chính xác trả về `T1110_brute_force.txt` và `CVE-2023-20198.txt`. Câu hỏi về chuỗi đăng nhập SSH thất bại rồi thành công trả về playbook `PB-ATTACK-AN1522.txt`. Ca tích hợp cũng kiểm tra rằng câu hỏi có ID MITRE nhưng chọn kho playbook vẫn trả playbook.

Bộ `tests/` hiện có một lỗi thu thập ở `test_investigation_reasoning.py` do thiếu `tool_options`. Bỏ riêng module đó và bật kiểm thử dữ liệu local, lần chạy cuối đạt **342 passed, 2 failed, 9 skipped**. Hai assertion lỗi lặp lại ở kiểm thử scope IP của listener và chọn playbook cho sự kiện tài khoản Linux. Đã tái hiện hai lỗi này cùng lỗi import trên bản trích từ commit `f193f7e`. Một lượt chạy rộng còn gặp lỗi ở `test_old_queued_event_is_not_merged_but_live_later_event_is`. Ca này đạt khi chạy riêng và trong lần chạy cuối, nguyên nhân chưa xác định.

Trước khi nối Planner, backend cần cấp grant ở điểm vào của worker, truyền đúng phần ngân sách message và duy trì phân tách giữa dữ kiện với tài liệu tham khảo. Chất lượng lập kế hoạch, khả năng suy luận của RedSage và độ trễ của workflow là các mục kiểm thử ở phase sau.
