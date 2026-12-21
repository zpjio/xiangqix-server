//! Strict Xiangqi FEN setup & ICCS move sequence validator.
//!
//! Enforces official Chinese Chess piece placement rules, piece limits,
//! no flying generals, non-mover not already in check, and legal ICCS moves
//! so illegal puzzle positions can never enter the cloud training catalog.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Red,
    Black,
}

impl Side {
    fn opp(self) -> Self {
        match self {
            Side::Red => Side::Black,
            Side::Black => Side::Red,
        }
    }
}

type Board = [[Option<char>; 9]; 10];

fn is_red(p: char) -> bool {
    p.is_ascii_uppercase()
}

fn belongs_to(p: Option<char>, side: Side) -> bool {
    match (p, side) {
        (Some(c), Side::Red) => is_red(c),
        (Some(c), Side::Black) => c.is_ascii_lowercase(),
        _ => false,
    }
}

fn is_legal_red_advisor(r: usize, c: usize) -> bool {
    matches!((r, c), (7, 3) | (7, 5) | (8, 4) | (9, 3) | (9, 5))
}

fn is_legal_black_advisor(r: usize, c: usize) -> bool {
    matches!((r, c), (0, 3) | (0, 5) | (1, 4) | (2, 3) | (2, 5))
}

fn is_legal_red_elephant(r: usize, c: usize) -> bool {
    matches!(
        (r, c),
        (5, 2) | (5, 6) | (7, 0) | (7, 4) | (7, 8) | (9, 2) | (9, 6)
    )
}

fn is_legal_black_elephant(r: usize, c: usize) -> bool {
    matches!(
        (r, c),
        (0, 2) | (0, 6) | (2, 0) | (2, 4) | (2, 8) | (4, 2) | (4, 6)
    )
}

fn max_piece_count(p: char) -> Option<usize> {
    match p {
        'K' | 'k' => Some(1),
        'A' | 'a' | 'B' | 'b' | 'R' | 'r' | 'N' | 'n' | 'C' | 'c' => Some(2),
        'P' | 'p' => Some(5),
        _ => None,
    }
}

pub fn parse_fen(fen: &str) -> Result<(Board, Side), String> {
    let parts: Vec<&str> = fen.split_whitespace().collect();
    if parts.is_empty() {
        return Err("FEN 不能为空".to_string());
    }
    let rows: Vec<&str> = parts[0].split('/').collect();
    if rows.len() != 10 {
        return Err(format!("FEN 行数必须为 10 行，当前为 {} 行", rows.len()));
    }
    let side = match parts.get(1).copied().unwrap_or("w") {
        "w" | "r" => Side::Red,
        "b" => Side::Black,
        other => return Err(format!("无效的行棋方标识: {other}")),
    };

    let mut board: Board = [[None; 9]; 10];
    for (r, row) in rows.iter().enumerate() {
        let mut c = 0usize;
        for ch in row.chars() {
            if let Some(d) = ch.to_digit(10) {
                if d == 0 {
                    return Err(format!("FEN 第 {} 行包含非法数字 0", r + 1));
                }
                c += d as usize;
                if c > 9 {
                    return Err(format!("FEN 第 {} 行列数超过 9", r + 1));
                }
            } else if max_piece_count(ch).is_some() {
                if c >= 9 {
                    return Err(format!("FEN 第 {} 行列数超过 9", r + 1));
                }
                board[r][c] = Some(ch);
                c += 1;
            } else {
                return Err(format!("FEN 第 {} 行包含未知棋子字符 '{}'", r + 1, ch));
            }
        }
        if c != 9 {
            return Err(format!("FEN 第 {} 行列数为 {}，应为 9", r + 1, c));
        }
    }
    Ok((board, side))
}

fn find_king(board: &Board, side: Side) -> Option<(usize, usize)> {
    let target = if side == Side::Red { 'K' } else { 'k' };
    for (r, row) in board.iter().enumerate() {
        for (c, cell) in row.iter().enumerate() {
            if *cell == Some(target) {
                return Some((r, c));
            }
        }
    }
    None
}

fn is_in_check(board: &Board, side: Side) -> bool {
    let Some((kr, kc)) = find_king(board, side) else {
        return true;
    };
    let (opp_r, opp_c, opp_k, opp_n, opp_p) = match side {
        Side::Red => ('r', 'c', 'k', 'n', 'p'),
        Side::Black => ('R', 'C', 'K', 'N', 'P'),
    };

    // Orthogonal: Rook, Cannon, Flying General
    let dirs: [(isize, isize); 4] = [(-1, 0), (1, 0), (0, -1), (0, 1)];
    for (dr, dc) in dirs {
        let mut r = kr as isize + dr;
        let mut c = kc as isize + dc;
        let mut screens = 0usize;
        while (0..10).contains(&r) && (0..9).contains(&c) {
            if let Some(p) = board[r as usize][c as usize] {
                if screens == 0 {
                    if p == opp_r || (p == opp_k && dc == 0) {
                        return true;
                    }
                    screens = 1;
                } else if screens == 1 {
                    if p == opp_c {
                        return true;
                    }
                    break;
                }
            }
            r += dr;
            c += dc;
        }
    }

    // Knights & Pawns
    let knight_steps: [(isize, isize, isize, isize); 8] = [
        (-2, -1, -1, 0),
        (-2, 1, -1, 0),
        (2, -1, 1, 0),
        (2, 1, 1, 0),
        (-1, -2, 0, -1),
        (1, -2, 0, -1),
        (-1, 2, 0, 1),
        (1, 2, 0, 1),
    ];
    for r in 0..10 {
        for c in 0..9 {
            match board[r][c] {
                Some(p) if p == opp_n => {
                    for (dr, dc, lr, lc) in knight_steps {
                        let nr = r as isize + dr;
                        let nc = c as isize + dc;
                        let br = r as isize + lr;
                        let bc = c as isize + lc;
                        if nr == kr as isize
                            && nc == kc as isize
                            && (0..10).contains(&br)
                            && (0..9).contains(&bc)
                            && board[br as usize][bc as usize].is_none()
                        {
                            return true;
                        }
                    }
                }
                Some(p) if p == opp_p => match side {
                    Side::Red => {
                        if (r + 1 == kr && c == kc) || (r >= 5 && r == kr && c.abs_diff(kc) == 1) {
                            return true;
                        }
                    }
                    Side::Black => {
                        if (kr + 1 == r && c == kc) || (r <= 4 && r == kr && c.abs_diff(kc) == 1) {
                            return true;
                        }
                    }
                },
                _ => {}
            }
        }
    }

    false
}

/// Validates that a FEN represents a strictly legal Xiangqi setup position.
pub fn validate_setup_fen(fen: &str) -> Result<(Board, Side), String> {
    let (board, side) = parse_fen(fen)?;
    let mut counts = std::collections::HashMap::<char, usize>::new();

    for (r, row) in board.iter().enumerate() {
        for (c, cell) in row.iter().enumerate() {
            let Some(p) = *cell else {
                continue;
            };
            *counts.entry(p).or_insert(0) += 1;
            match p {
                'K' => {
                    if !((7..=9).contains(&r) && (3..=5).contains(&c)) {
                        return Err(format!("红帅位于九宫外 ({r},{c})"));
                    }
                }
                'k' => {
                    if !((0..=2).contains(&r) && (3..=5).contains(&c)) {
                        return Err(format!("黑将位于九宫外 ({r},{c})"));
                    }
                }
                'A' => {
                    if !is_legal_red_advisor(r, c) {
                        return Err(format!("红仕位于非法九宫点位 ({r},{c})"));
                    }
                }
                'a' => {
                    if !is_legal_black_advisor(r, c) {
                        return Err(format!("黑士位于非法九宫点位 ({r},{c})"));
                    }
                }
                'B' => {
                    if !is_legal_red_elephant(r, c) {
                        return Err(format!("红相位于非法象位 ({r},{c})"));
                    }
                }
                'b' => {
                    if !is_legal_black_elephant(r, c) {
                        return Err(format!("黑象位于非法象位 ({r},{c})"));
                    }
                }
                'P' => {
                    if r >= 7 {
                        return Err(format!("红兵不能位于己方底线后方 ({r},{c})"));
                    }
                    if (r == 5 || r == 6) && c % 2 != 0 {
                        return Err(format!("未过河红兵只能位于奇数路 ({r},{c})"));
                    }
                }
                'p' => {
                    if r <= 2 {
                        return Err(format!("黑卒不能位于己方底线后方 ({r},{c})"));
                    }
                    if (r == 3 || r == 4) && c % 2 != 0 {
                        return Err(format!("未过河黑卒只能位于奇数路 ({r},{c})"));
                    }
                }
                _ => {}
            }
        }
    }

    if counts.get(&'K').copied().unwrap_or(0) != 1 {
        return Err("红方必须且只能有一枚「帥」".to_string());
    }
    if counts.get(&'k').copied().unwrap_or(0) != 1 {
        return Err("黑方必须且只能有一枚「將」".to_string());
    }
    for (&p, &cnt) in &counts {
        if let Some(limit) = max_piece_count(p) {
            if cnt > limit {
                return Err(format!("棋子 '{p}' 数量为 {cnt}，超过上限 {limit}"));
            }
        }
    }

    if let (Some((kr, kc)), Some((br, bc))) =
        (find_king(&board, Side::Red), find_king(&board, Side::Black))
    {
        if kc == bc && ((br + 1)..kr).all(|row| board[row][kc].is_none()) {
            return Err("红帥与黑將不可直接照面".to_string());
        }
    }

    if is_in_check(&board, side.opp()) {
        return Err("非行棋方已处于被将军状态，局面不合法".to_string());
    }

    Ok((board, side))
}

fn parse_iccs(mv: &str) -> Result<(usize, usize, usize, usize), String> {
    let b = mv.trim().as_bytes();
    if b.len() != 4 {
        return Err(format!("无效的 ICCS 着法格式: '{mv}'"));
    }
    let c1 = b[0].wrapping_sub(b'a');
    let r1_inv = b[1].wrapping_sub(b'0');
    let c2 = b[2].wrapping_sub(b'a');
    let r2_inv = b[3].wrapping_sub(b'0');
    if c1 >= 9 || c2 >= 9 || r1_inv >= 10 || r2_inv >= 10 {
        return Err(format!("ICCS 坐标越界: '{mv}'"));
    }
    Ok((
        (9 - r1_inv) as usize,
        c1 as usize,
        (9 - r2_inv) as usize,
        c2 as usize,
    ))
}

fn is_pseudo_legal_move(
    board: &Board,
    side: Side,
    r1: usize,
    c1: usize,
    r2: usize,
    c2: usize,
) -> bool {
    if r1 == r2 && c1 == c2 {
        return false;
    }
    let Some(p) = board[r1][c1] else {
        return false;
    };
    if !belongs_to(Some(p), side) || belongs_to(board[r2][c2], side) {
        return false;
    }
    let dr = r2 as isize - r1 as isize;
    let dc = c2 as isize - c1 as isize;
    match p.to_ascii_lowercase() {
        'k' => {
            let in_palace = match side {
                Side::Red => (7..=9).contains(&r2) && (3..=5).contains(&c2),
                Side::Black => (0..=2).contains(&r2) && (3..=5).contains(&c2),
            };
            in_palace && (dr.abs() + dc.abs() == 1)
        }
        'a' => {
            let legal_sq = match side {
                Side::Red => is_legal_red_advisor(r2, c2),
                Side::Black => is_legal_black_advisor(r2, c2),
            };
            legal_sq && dr.abs() == 1 && dc.abs() == 1
        }
        'b' => {
            let legal_sq = match side {
                Side::Red => is_legal_red_elephant(r2, c2),
                Side::Black => is_legal_black_elephant(r2, c2),
            };
            legal_sq
                && dr.abs() == 2
                && dc.abs() == 2
                && board[(r1 + r2) / 2][(c1 + c2) / 2].is_none()
        }
        'n' => {
            if dr.abs() == 2 && dc.abs() == 1 {
                board[(r1 as isize + dr / 2) as usize][c1].is_none()
            } else if dr.abs() == 1 && dc.abs() == 2 {
                board[r1][(c1 as isize + dc / 2) as usize].is_none()
            } else {
                false
            }
        }
        'r' => {
            if dr != 0 && dc != 0 {
                return false;
            }
            let step_r = dr.signum();
            let step_c = dc.signum();
            let mut r = r1 as isize + step_r;
            let mut c = c1 as isize + step_c;
            while r != r2 as isize || c != c2 as isize {
                if board[r as usize][c as usize].is_some() {
                    return false;
                }
                r += step_r;
                c += step_c;
            }
            true
        }
        'c' => {
            if dr != 0 && dc != 0 {
                return false;
            }
            let step_r = dr.signum();
            let step_c = dc.signum();
            let mut r = r1 as isize + step_r;
            let mut c = c1 as isize + step_c;
            let mut between = 0usize;
            while r != r2 as isize || c != c2 as isize {
                if board[r as usize][c as usize].is_some() {
                    between += 1;
                }
                r += step_r;
                c += step_c;
            }
            if board[r2][c2].is_none() {
                between == 0
            } else {
                between == 1
            }
        }
        'p' => match side {
            Side::Red => (dr == -1 && dc == 0) || (r1 <= 4 && dr == 0 && dc.abs() == 1),
            Side::Black => (dr == 1 && dc == 0) || (r1 >= 5 && dr == 0 && dc.abs() == 1),
        },
        _ => false,
    }
}

/// Validates both initial FEN setup legality and every move in `solution_iccs`.
pub fn validate_training_puzzle(fen: &str, solution_iccs: &[String]) -> Result<(), String> {
    let (mut board, mut side) = validate_setup_fen(fen)?;
    for (idx, mv) in solution_iccs.iter().enumerate() {
        let (r1, c1, r2, c2) = parse_iccs(mv)?;
        if !is_pseudo_legal_move(&board, side, r1, c1, r2, c2) {
            return Err(format!("第 {} 步着法 '{}' 不符合行棋规则", idx + 1, mv));
        }
        let mut next = board;
        next[r2][c2] = next[r1][c1];
        next[r1][c1] = None;
        if is_in_check(&next, side) {
            return Err(format!(
                "第 {} 步着法 '{}' 会导致己方被将军/送将",
                idx + 1,
                mv
            ));
        }
        board = next;
        side = side.opp();
    }
    Ok(())
}

/// Preview metadata extracted from a FEN for admin dry-run board rendering.
pub struct BoardPreview {
    pub side_to_move: &'static str,
    pub piece_count: usize,
    pub rows: Vec<String>,
}

pub fn build_board_preview(fen: &str) -> Result<BoardPreview, String> {
    let (board, side) = parse_fen(fen)?;
    let mut piece_count = 0usize;
    let mut rows = Vec::with_capacity(10);
    for row in &board {
        let mut s = String::with_capacity(9);
        for cell in row {
            if let Some(ch) = cell {
                piece_count += 1;
                s.push(*ch);
            } else {
                s.push('.');
            }
        }
        rows.push(s);
    }
    Ok(BoardPreview {
        side_to_move: if side == Side::Red { "red" } else { "black" },
        piece_count,
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_legal_iron_bolt_and_solution() {
        let res = validate_training_puzzle(
            "3k5/4a4/3P5/9/2R6/9/9/4C4/9/4K4 w - - 0 1",
            &["c5c9".to_string()],
        );
        assert!(res.is_ok(), "unexpected error: {res:?}");
    }

    #[test]
    fn rejects_illegal_advisor_square() {
        let err = validate_setup_fen("3k5/3aa4/9/9/2R6/9/9/4C4/9/4K4 w - - 0 1").unwrap_err();
        assert!(err.contains("黑士位于非法九宫点位"));
    }

    #[test]
    fn rejects_black_pawn_behind_start_rank() {
        let err = validate_setup_fen("4ka3/4p4/9/9/4N4/9/9/3C5/9/4K4 w - - 0 1").unwrap_err();
        assert!(err.contains("黑卒不能位于己方底线后方"));
    }

    #[test]
    fn rejects_uncrossed_red_pawn_on_even_file() {
        let err = validate_setup_fen("3k5/4a4/9/9/9/3P5/9/9/9/4K4 w - - 0 1").unwrap_err();
        assert!(err.contains("未过河红兵只能位于奇数路"));
    }

    #[test]
    fn rejects_facing_generals() {
        let err = validate_setup_fen("4k4/9/9/9/9/9/9/9/9/4K4 w - - 0 1").unwrap_err();
        assert!(err.contains("不可直接照面"));
    }

    #[test]
    fn rejects_illegal_solution_move() {
        let err = validate_training_puzzle(
            "3k5/4a4/3P5/9/2R6/9/9/4C4/9/4K4 w - - 0 1",
            &["c5d9".to_string()],
        )
        .unwrap_err();
        assert!(err.contains("不符合行棋规则"));
    }
}
