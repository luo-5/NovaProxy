use super::*;
pub fn select<'a, T>(
    items: &'a [T],
    key: &str,
    fields: impl Fn(&T) -> (&str, &str),
) -> Result<&'a T> {
    let q = key.trim().to_lowercase();
    if q.is_empty() {
        return Err(invalid("选择器不能为空"));
    }
    if let Ok(i) = q.parse::<usize>() {
        return i
            .checked_sub(1)
            .and_then(|n| items.get(n))
            .ok_or_else(|| invalid("序号越界"));
    }
    for priority in 0..4 {
        let matches: Vec<_> = items
            .iter()
            .enumerate()
            .filter(|(_, x)| {
                let (id, name) = fields(x);
                match priority {
                    0 => id.eq_ignore_ascii_case(&q),
                    1 => q.len() >= 4 && id.to_lowercase().starts_with(&q),
                    2 => name.trim().to_lowercase() == q,
                    _ => name.to_lowercase().contains(&q),
                }
            })
            .collect();
        match matches.as_slice() {
            [] => continue,
            [(_, x)] => return Ok(x),
            _ => {
                return Err(Error(
                    2,
                    format!(
                        "多个匹配，请指定序号\n{}",
                        matches
                            .iter()
                            .map(|(i, x)| format!("{}  {}", i + 1, output::clean(fields(x).1)))
                            .collect::<Vec<_>>()
                            .join("\n")
                    ),
                ))
            }
        }
    }
    Err(invalid("找不到匹配项"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn order() {
        let items = [("ab123", "纽约"), ("ab124", " HK "), ("c5678", "HK-2")];
        let get = |s| select(&items, s, |v| *v).copied();
        for s in ["2", "hk", "ab124"] {
            assert_eq!(get(s).unwrap(), items[1])
        }
        assert!(get("ab12").is_err());
        assert!(get("0").is_err());
        assert_eq!(get("约").unwrap(), items[0]);
        assert_eq!(get("c567").unwrap(), items[2]);
    }
}
