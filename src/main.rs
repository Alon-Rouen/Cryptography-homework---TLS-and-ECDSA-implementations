mod task1_sigdhl;
mod task2_tls;
mod task3_ecdsa_attack;

fn main() {
    println!("===== TASK 1 =====");
    task1_sigdhl::demo_sigdhl();

    println!("===== TASK 2 =====");
    task2_tls::demo_tls();

    println!("===== TASK 3 =====");
    task3_ecdsa_attack::demo_attack();
}
