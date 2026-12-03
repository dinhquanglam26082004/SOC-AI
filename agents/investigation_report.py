"""Shared report language rules for Adaptive V2."""
import re

REPORT_LANGUAGE = '''BẮT BUỘC viết toàn bộ nội dung diễn giải bằng tiếng Việt có dấu: reasoning, findings.statement,
hypotheses.statement, hypotheses.question, unknowns và recommendations. Không viết câu diễn giải bằng tiếng Anh.
Giữ nguyên tên tấn công và kỹ thuật như DoS, DDoS, DNS tunneling, SSH brute force, tên tool, IP, đường dẫn và ID.
Giữ nguyên các khóa JSON, giá trị enum và evidence_id. Không thay đổi kết luận hoặc sự kiện để dịch ngôn ngữ.'''

REPORT_STYLE = '''Trình bày dễ đọc và đi thẳng vào thông tin đã có:
- reasoning: tóm tắt tối đa hai câu, phân biệt điều đã quan sát với điều chưa rõ.
- findings: mỗi mục trình bày một phát hiện và dẫn evidence_ids tương ứng; chỉ nêu số liệu thực sự có trong bằng chứng.
- unknowns: mỗi mục nêu một thông tin còn thiếu; recommendations: mỗi mục nêu một bước cụ thể.
- Dùng câu ngắn, hạn chế lặp ý và không chèn tiêu đề Markdown trong câu. Ghi ID vào trường evidence_ids thay vì viết ID dài trong reasoning.
- Chỉ gắn mỗi evidence_id với thông tin thực sự có trong bản ghi đó; cảnh báo của công cụ phát hiện là cảnh báo, không mặc định là xác minh độc lập. Phân biệt sự kiện, bằng chứng bổ trợ và suy luận.
- Nếu có nhiều sự kiện liên quan, nêu trình tự theo thời gian và kết quả quan sát; không suy ra quan hệ nhân quả chỉ từ thời gian hoặc coi thao tác gỡ thành công là hệ thống đã sạch.
- Mọi thời gian nêu trong câu phải lấy từ trường có hậu tố _local và ghi rõ múi giờ; không trình bày giờ UTC như giờ địa phương.
Tự đưa ra nhận định và đề xuất theo bằng chứng, không điền số liệu hoặc kết luận khi dữ liệu không có.'''


_ENGLISH_REPORT_WORDS = frozenset('the a an and or is are was were has have had from with to of for in on by not no this that these those indicates indicate suggests suggest observed detected failed attempts attack traffic connection connections authentication source destination evidence analysis requires investigate review verify unverified whether unauthorized access impact possible potential multiple insufficient check'.split())
_VIETNAMESE_REPORT_WORDS = frozenset('cảnh báo có không từ đến và của trong cho với đã được là các một này thấy chưa cần theo kiểm tra nguồn đích bản ghi bằng chứng kết nối đăng nhập xác thực nghi ngờ tấn công'.split())
_VIETNAMESE_ACCENTS = re.compile(r'[àáạảãâầấậẩẫăằắặẳẵèéẹẻẽêềếệểễìíịỉĩòóọỏõôồốộổỗơờớợởỡùúụủũưừứựửữỳýỵỷỹđ]', re.I)


def report_language_errors(report):
    """Flag likely English prose; technical names/identifiers alone are permitted.

    This is a conservative heuristic, not a language-identification guarantee.
    """
    fields = [('reasoning', report.get('reasoning', ''))]
    fields += [(f'findings[{i}].statement', item.get('statement', '')) for i, item in enumerate(report.get('findings', []))]
    for i, item in enumerate(report.get('hypotheses', [])):
        fields.extend([(f'hypotheses[{i}].statement', item.get('statement', '')),
                       (f'hypotheses[{i}].question', item.get('question', ''))])
    for key in ('unknowns', 'recommendations'):
        fields.extend((f'{key}[{i}]', value) for i, value in enumerate(report.get(key, [])))
    errors = []
    for path, value in fields:
        for sentence in re.split(r'(?<=[.!?])\s+', str(value)):
            words = re.findall(r"[A-Za-zÀ-ỹ]+", sentence.casefold())
            english = sum(word in _ENGLISH_REPORT_WORDS for word in words)
            vietnamese = sum(word in _VIETNAMESE_REPORT_WORDS for word in words)
            if (english >= 2 and english > vietnamese) or (english >= 1 and len(words) >= 2 and not _VIETNAMESE_ACCENTS.search(sentence) and vietnamese == 0):
                errors.append(path)
                break
    return errors


